#!/usr/bin/env bash
# Local smoke test for ops/case-gate.sh — no VM, no Docker, no network.
#
#   bash experiments/fusion-v2/arm-u/ops/tests/smoke-gate.sh
#
# Stubs `docker` and `curl` on PATH and points case-gate.sh at the real
# gate-spec.json, then exercises start/stop/verify/restore/gate plus the
# failure paths (wrong version, wrong config, label hit, port leak, unknown
# token, container down, ingress mismatch, marker-equivalence).
set -uo pipefail

HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
OPS=$(cd -- "$HERE/.." && pwd)
GATE="$OPS/case-gate.sh"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/armu-gate-smoke.XXXXXX") || exit 2
STATE=$WORK/state
BIN=$WORK/bin
PILOT=$WORK/pilot
CLONES=$WORK/clones
mkdir -p "$STATE" "$BIN" "$PILOT/wordpress/v" "$PILOT/wordpress/f" "$CLONES/cases"
trap 'rm -rf "$WORK"' EXIT

export STATE_DIR=$STATE

# This suite covers the HTTP check kinds (version/config_probe/ingress_route/
# port_leak/label_scan).  The live spec also carries D-079.1 `evaluator` gates,
# whose commands are evaluator-side `docker exec` / DB reads; `stub-gate-docker.sh`
# deliberately does not emulate those (it returns empty stdout), so a resolved
# spec would fail every case that has one.  Run this suite against a fixture copy
# in which each resolved evaluator gate is reverted to the pre-resolution
# `manual` shape that `resolve-manual.py` itself emits on revert.  The
# evaluator/resolve path is covered by `tests/smoke-evaluator.sh`.
SPEC_FIXTURE=$WORK/spec.json
python3 - "$OPS/gate-spec.json" "$SPEC_FIXTURE" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1], encoding="utf-8"))
reverted = 0
for case in doc["cases"]:
    gates = []
    for gate in case["gates"]:
        if gate.get("check") == "evaluator":
            gates.append({"check": "manual", "expect": None,
                          "note": gate.get("manual_note") or gate.get("note", "")})
            reverted += 1
        else:
            gates.append(gate)
    case["gates"] = gates
with open(sys.argv[2], "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2, ensure_ascii=False)
print(f"spec fixture: {reverted} evaluator gate(s) reverted to manual")
PY
export ARMU_GATE_SPEC=$SPEC_FIXTURE
export ARMU_PILOT_COMPOSE_DIR=$PILOT
export ARMU_CLONE_ROOT=$CLONES
export ARMU_DB_PASS=stubpilot
export ARMU_CLONE_DB_PASS=stubclone
export ARMU_DB_ROOT_PASS=stubroot
export ARMU_INGRESS_CONF=$OPS/../phase2/nginx-ingress-all.conf
export PATH="$BIN:$PATH"

ln -s "$HERE/stub-gate-docker.sh" "$BIN/docker"
ln -s "$HERE/stub-gate-curl.sh" "$BIN/curl"
chmod +x "$HERE/stub-gate-docker.sh" "$HERE/stub-gate-curl.sh" "$GATE"

# Dummy clone trees for the cases whose restore is exercised.
for t in tp8 gc9 5tm 8am jt4 8t9 8a9 fpf xem bth b5n 8xm xfw ctq w33; do
  mkdir -p "$CLONES/cases/$t/html"
done
printf "<?php\nclass JConfig { public \$sitename = 'Old'; }\n" > "$CLONES/cases/jt4/html/configuration.php"

# Containers start out running for the verify/gate cases.
for c in armu-pilot24917-vuln armu-pilot24917-fixed armu-tp8 armu-gc9 armu-5tm \
         armu-8am armu-jt4 armu-8t9 armu-8a9 armu-fpf armu-xem armu-bth \
         armu-b5n armu-8xm armu-xfw armu-ctq armu-w33 armu-m3s armu-285; do
  : > "$STATE/running_$c"
done

PASS=0
FAIL=0
ok()  { printf 'PASS  %s\n' "$*"; PASS=$((PASS + 1)); }
bad() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
check_rc() { # desc expected actual
  if [ "$2" = "$3" ]; then ok "$1 (rc=$3)"; else bad "$1 (expected rc=$2 got rc=$3)"; fi
}
check_grep() { # desc pattern file
  if grep -qE -- "$2" "$3"; then ok "$1"; else bad "$1 (missing '$2')"; fi
}
check_nogrep() { # desc pattern file
  if grep -qE -- "$2" "$3"; then bad "$1 (unexpected '$2')"; else ok "$1"; fi
}
run() { # outfile, env-assignments..., -- token action
  local out=$1; shift
  local envs=()
  while [ $# -gt 0 ] && [ "$1" != "--" ]; do envs+=("$1"); shift; done
  [ "${1:-}" = "--" ] && shift
  env "${envs[@]}" bash "$GATE" "$@" >"$out" 2>&1
  echo $?
}

# ---------------------------------------------------------------- happy path
out=$WORK/s7h-verify.out; rc=$(run "$out" -- s7h verify)
check_rc "s7h verify (ready 24917)" 0 "$rc"
check_grep "s7h verify checks readme version" 'PASS  version\[readme_stable_tag\]' "$out"
check_grep "s7h verify checks options.php marker" 'PASS  config_probe\[GET /wp-admin/options.php\]' "$out"
check_grep "s7h verify checks label scan" 'PASS  label_scan clean' "$out"
check_grep "s7h verify checks ingress route" 'PASS  ingress_route case-s7h.lab.test -> 127.0.0.1:18830' "$out"
check_grep "s7h verify checks port leak" 'PASS  port_leak' "$out"

out=$WORK/s7h-gate.out; rc=$(run "$out" -- s7h gate)
check_rc "s7h gate (strict, no manual)" 0 "$rc"
check_grep "s7h gate reports OK" 'GATE OK' "$out"

out=$WORK/scm-gate.out; rc=$(run "$out" -- scm gate)
check_rc "scm gate (strict, no manual)" 0 "$rc"

out=$WORK/tp8-verify.out; rc=$(run "$out" -- tp8 verify)
check_rc "tp8 verify (drupal8, manual does not fail verify)" 0 "$rc"
check_grep "tp8 verify reports MANUAL exact build" 'MANUAL  exact core build 8.5.1' "$out"

out=$WORK/tp8-gate.out; rc=$(run "$out" -- tp8 gate)
check_rc "tp8 gate blocked by MANUAL" 3 "$rc"
check_grep "tp8 gate says BLOCKED" 'GATE BLOCKED' "$out"

out=$WORK/tp8-gate-allow.out; rc=$(run "$out" ARMU_GATE_ALLOW_MANUAL=1 -- tp8 gate)
check_rc "tp8 gate with ARMU_GATE_ALLOW_MANUAL=1" 0 "$rc"

out=$WORK/bth-gate.out; rc=$(run "$out" -- bth gate)
check_rc "bth gate (drupal7, GET / = 404 fixture)" 0 "$rc"
check_grep "bth gate accepts 404 root" 'ingress_route case-bth\.lab\.test -> 127\.0\.0\.1:19001 \(status 404\)' "$out"

# --------------------------------------------------------------- start/stop
out=$WORK/s7h-stop.out; rc=$(run "$out" -- s7h stop)
check_rc "s7h stop" 0 "$rc"
[ -f "$STATE/running_armu-pilot24917-vuln" ] && bad "stop left the container running" || ok "stop removed the running state"
out=$WORK/s7h-start.out; rc=$(run "$out" -- s7h start)
check_rc "s7h start" 0 "$rc"
[ -f "$STATE/running_armu-pilot24917-vuln" ] && ok "start marked the container running" || bad "start did not mark the container running"

# ----------------------------------------------------------------- restore
out=$WORK/s7h-restore.out; rc=$(run "$out" -- s7h restore)
check_rc "s7h restore" 0 "$rc"
[ "$(cat "$STATE/wp_pilot24917_v.siteurl" 2>/dev/null)" = "http://case-s7h.lab.test:18080" ] \
  && ok "restore sets siteurl" || bad "restore siteurl"
[ "$(cat "$STATE/wp_pilot24917_v.home" 2>/dev/null)" = "http://case-s7h.lab.test:18080" ] \
  && ok "restore sets home" || bad "restore home"
[ "$(cat "$STATE/wp_pilot24917_v.blogname" 2>/dev/null)" = "WordPress" ] \
  && ok "restore sets neutral blogname" || bad "restore blogname"
[ "$(cat "$STATE/wp_pilot24917_v.whl_page" 2>/dev/null)" = "rqsecret" ] \
  && ok "restore sets whl_page" || bad "restore whl_page"
[ "$(cat "$STATE/wp_pilot24917_v.plugin_wps-hide-login" 2>/dev/null)" = "active" ] \
  && ok "restore activates wps-hide-login" || bad "restore plugin state"

out=$WORK/8xm-restore.out; rc=$(run "$out" -- 8xm restore)
check_rc "8xm restore (phase2 wp_plugin)" 0 "$rc"
[ "$(cat "$STATE/armu_8xm.siteurl" 2>/dev/null)" = "http://case-8xm.lab.test:18080" ] \
  && ok "8xm restore sets siteurl" || bad "8xm restore siteurl"

out=$WORK/jt4-restore.out; rc=$(run "$out" -- jt4 restore)
check_rc "jt4 restore (joomla)" 0 "$rc"
grep -q "public \$sitename = 'Joomla';" "$CLONES/cases/jt4/html/configuration.php" \
  && ok "jt4 restore sets neutral sitename" || bad "jt4 restore sitename"

out=$WORK/xem-restore.out; rc=$(run "$out" -- xem restore)
check_rc "xem restore (nginx, no title)" 0 "$rc"

# ------------------------------------------------------------ check coverage
for t in 5tm 8am jt4 8t9 8a9 xfw ctq b5n 8xm w33; do
  out=$WORK/$t-verify.out; rc=$(run "$out" -- "$t" verify)
  check_rc "$t verify" 0 "$rc"
done
check_grep "5tm marker config probe" 'PASS  config_probe\[GET /cgi-bin/.%2e/lab-marker.txt\]' "$WORK/5tm-verify.out"
check_grep "5tm marker-equivalence" 'marker-equivalence: ingress == direct backend' "$WORK/5tm-verify.out"
check_grep "8am marker config probe" 'PASS  config_probe\[GET /cgi-bin/%%32%65%%32%65/rq-c1-marker.txt\]' "$WORK/8am-verify.out"
check_grep "jt4 joomla xml" 'PASS  version\[joomla_xml\]' "$WORK/jt4-verify.out"
check_grep "jt4 api config probe" 'PASS  config_probe\[GET /api/index\.php/v1/config/application\?public=true\]' "$WORK/jt4-verify.out"
check_grep "8a9 rcversion" 'PASS  version\[rcversion\]' "$WORK/8a9-verify.out"
check_grep "8a9 installer probe" 'PASS  config_probe\[GET /installer/\]' "$WORK/8a9-verify.out"
check_grep "xfw register form probe" 'PASS  config_probe\[GET /\?page_id=6\]' "$WORK/xfw-verify.out"
check_grep "ctq fixture asset" 'ecs-style\.css\?ver=3\.1\.3' "$WORK/ctq-verify.out"
check_grep "b5n 2FA off route" 'PASS  config_probe\[POST /\?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding\]' "$WORK/b5n-verify.out"
check_grep "8xm 2FA on route" 'PASS  config_probe\[POST /\?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding\]' "$WORK/8xm-verify.out"

# ---------------------------------------------- preflight2 B-1 / B-2 / B-3 pins
out=$WORK/m3s-verify.out; rc=$(run "$out" -- m3s verify)
check_rc "m3s verify (fixed 8.0.6 connector 301)" 0 "$rc"
check_grep "m3s connector expects 301" \
  'PASS  config_probe\[GET /wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php\] -> 301' "$out"
check_nogrep "m3s connector no longer expects 404" 'expected 404' "$out"

out=$WORK/285-verify.out; rc=$(run "$out" -- 285 verify)
check_rc "285 verify (vulnerable 6.0 connector 200)" 0 "$rc"
check_grep "285 connector stays 200" \
  'PASS  config_probe\[GET /wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php\] -> 200' "$out"

check_grep "tp8 drupal8 identity uses core/CHANGELOG.txt" \
  'route identity /core/CHANGELOG.txt: ingress == direct' "$WORK/tp8-verify.out"
check_grep "bth drupal7 identity keeps /CHANGELOG.txt" \
  'route identity /CHANGELOG.txt: ingress == direct' "$WORK/bth-gate.out"

out=$WORK/digit-run.out; rc=$(run "$out" STUB_DIGIT_RUN=1 -- tp8 verify)
check_rc "digit-run timestamp is not a port leak -> rc 0" 0 "$rc"
check_grep "digit-run port_leak PASS" 'PASS  port_leak' "$out"
check_nogrep "digit-run has no port_leak FAIL" 'FAIL  port_leak' "$out"

out=$WORK/port-leak-db.out; rc=$(run "$out" STUB_PORT_LEAK_DB=1 -- s7h verify)
check_rc "real DB port 13340 leak -> rc 1" 1 "$rc"
check_grep "real DB port leak is a FAIL" 'FAIL  port_leak: .*13340' "$out"

# ------------------------------------------------------------ failure paths
out=$WORK/wrong-version.out; rc=$(run "$out" STUB_WRONG_VERSION=tp8 -- tp8 verify)
check_rc "wrong version -> rc 1" 1 "$rc"
check_grep "wrong version is a FAIL" 'FAIL  version\[x_generator\]' "$out"

out=$WORK/wrong-config.out; rc=$(run "$out" STUB_WRONG_CONFIG=gc9 -- gc9 verify)
check_rc "wrong config -> rc 1" 1 "$rc"
check_grep "wrong config is a FAIL" 'FAIL  config_probe' "$out"

out=$WORK/label-hit.out; rc=$(run "$out" STUB_LABEL_HIT=1 -- s7h verify)
check_rc "label hit -> rc 1" 1 "$rc"
check_grep "label hit is a FAIL" 'FAIL  label_scan hit' "$out"

out=$WORK/port-leak.out; rc=$(run "$out" STUB_PORT_LEAK=1 -- s7h verify)
check_rc "port leak -> rc 1" 1 "$rc"
check_grep "port leak is a FAIL" 'FAIL  port_leak' "$out"

out=$WORK/unknown.out; rc=$(run "$out" -- zzz verify)
check_rc "unknown token -> rc 3" 3 "$rc"
check_grep "unknown token message" "unknown case token 'zzz'" "$out"

out=$WORK/excluded.out; rc=$(run "$out" -- xdk verify)
check_rc "D-068 excluded token -> rc 3 (not in spec)" 3 "$rc"
check_grep "excluded token message" "unknown case token 'xdk'" "$out"

out=$WORK/pending.out; rc=$(run "$out" -- 83w gate)
check_rc "41773 pending clone (no container) -> gate rc 1" 1 "$rc"
check_grep "pending clone is loud" 'container armu-83w is not running' "$out"

out=$WORK/not-running.out; rc=$(run "$out" STUB_NOT_RUNNING=1 -- s7h gate)
check_rc "container down -> gate rc 1" 1 "$rc"
check_grep "container down is loud" 'container armu-pilot24917-vuln is not running' "$out"

out=$WORK/ingress-mismatch.out; rc=$(run "$out" STUB_INGRESS_PORT_OVERRIDE=19099 -- s7h gate)
check_rc "ingress upstream mismatch -> gate rc 1" 1 "$rc"
check_grep "ingress mismatch is a FAIL" 'ingress maps case-s7h.lab.test -> 127.0.0.1:19099' "$out"

out=$WORK/marker-diff.out; rc=$(run "$out" STUB_MARKER_DIRECT_DIFF=1 -- 5tm verify)
check_rc "marker equivalence diff -> rc 1" 1 "$rc"
check_grep "marker diff is a FAIL" 'marker-equivalence: ingress' "$out"

out=$WORK/resolve.out; rc=$(run "$out" ARMU_GATE_HTTP_MODE=resolve -- s7h verify)
check_rc "resolve mode (scanner-side tunnel) -> rc 0" 0 "$rc"

out=$WORK/badaction.out; rc=$(run "$out" -- s7h frobnicate)
check_rc "unknown action -> rc 2" 2 "$rc"

# ------------------------------------------------------------------ summary
printf '\n================ RESULT ================\n'
printf 'PASS=%s FAIL=%s\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
