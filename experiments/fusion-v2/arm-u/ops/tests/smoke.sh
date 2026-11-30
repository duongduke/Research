#!/usr/bin/env bash
# Local smoke tests for ops/case-ops.sh + ops/scan-labels.sh with stubbed
# docker/curl. No VM, no Docker, no network. Exit 0 = all checks pass.
#
#   bash experiments/fusion-v2/arm-u/ops/tests/smoke.sh
#
# The stubs live next to this file; the real cases-ready.json is read-only.
set -uo pipefail

HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ARMU=$(cd -- "$HERE/../.." && pwd)
OPS=$ARMU/ops
WORK=$(mktemp -d "${TMPDIR:-/tmp}/armu-smoke.XXXXXX") || exit 2
STATE=$WORK/state
COMPOSE=$WORK/compose
BIN=$WORK/bin
export STATE_DIR=$STATE
export PATH="$BIN:$PATH"
export ARMU_COMPOSE_DIR=$COMPOSE
export ARMU_READY_JSON=$OPS/cases-ready.json
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
note() { printf '\n=== %s ===\n' "$*"; }
check() { # description, expected_rc, actual_rc
  if [ "$2" = "$3" ]; then
    printf 'PASS  %-55s rc=%s\n' "$1" "$3"
    PASS=$((PASS + 1))
  else
    printf 'FAIL  %-55s expected rc=%s got rc=%s\n' "$1" "$2" "$3"
    FAIL=$((FAIL + 1))
  fi
}
check_grep() { # description, pattern, file
  if grep -qE "$2" "$3"; then
    printf 'PASS  %-55s matched %s\n' "$1" "$2"
    PASS=$((PASS + 1))
  else
    printf 'FAIL  %-55s missing %s\n' "$1" "$2"
    FAIL=$((FAIL + 1))
  fi
}
check_eq() { # description, expected_value, actual_value
  if [ "$2" = "$3" ]; then
    printf 'PASS  %-55s value=%s\n' "$1" "$3"
    PASS=$((PASS + 1))
  else
    printf 'FAIL  %-55s expected=%s got=%s\n' "$1" "$2" "$3"
    FAIL=$((FAIL + 1))
  fi
}

mkdir -p "$STATE" "$COMPOSE" "$BIN" "$COMPOSE/wordpress/v" "$COMPOSE/wordpress/f"
printf 'name: smoke\n' > "$COMPOSE/docker-compose.yml"
ln -s "$HERE/stub-docker.sh" "$BIN/docker"
ln -s "$HERE/stub-curl.sh" "$BIN/curl"
chmod +x "$HERE/stub-docker.sh" "$HERE/stub-curl.sh"

set_state() { # db, siteurl, home, blogname, whl, status, version
  local db=$1
  printf '%s' "$2" > "$STATE/$db.siteurl"
  printf '%s' "$3" > "$STATE/$db.home"
  printf '%s' "$4" > "$STATE/$db.blogname"
  printf '%s' "$5" > "$STATE/$db.whl_page"
  printf '%s' "$6" > "$STATE/$db.plugin_status"
  printf '%s' "$7" > "$STATE/$db.plugin_version"
}

reset_ready() {
  rm -rf "$STATE"; mkdir -p "$STATE"
  set_state wp_pilot24917_v 'http://case-s7h.lab.test:18080' 'http://case-s7h.lab.test:18080' 'WordPress' 'rqsecret' 'active' '1.9'
  set_state wp_pilot24917_f 'http://case-scm.lab.test:18080' 'http://case-scm.lab.test:18080' 'WordPress' 'rqsecret' 'active' '1.9.1'
}

reset_dirty_vuln() {
  reset_ready
  set_state wp_pilot24917_v 'http://127.0.0.1:18830' 'http://127.0.0.1:18830' 'B2 v' 'wrong' 'inactive' '1.9'
}

sib_fingerprint() {
  printf 'siteurl=%s home=%s blogname=%s whl=%s status=%s version=%s' \
    "$(cat "$STATE/wp_pilot24917_f.siteurl")" "$(cat "$STATE/wp_pilot24917_f.home")" \
    "$(cat "$STATE/wp_pilot24917_f.blogname")" "$(cat "$STATE/wp_pilot24917_f.whl_page")" \
    "$(cat "$STATE/wp_pilot24917_f.plugin_status")" "$(cat "$STATE/wp_pilot24917_f.plugin_version")"
}

# ---------------------------------------------------------------- restore
note "restore from dirty state (expect rc=0, ready state, sibling unchanged)"
reset_dirty_vuln
BEFORE=$(sib_fingerprint)
bash "$OPS/case-ops.sh" s7h restore > "$WORK/restore.out" 2>&1; rc=$?
check "restore dirty -> ready" 0 "$rc"
check_eq "restore sets siteurl" 'http://case-s7h.lab.test:18080' "$(cat "$STATE/wp_pilot24917_v.siteurl")"
check_eq "restore sets home" 'http://case-s7h.lab.test:18080' "$(cat "$STATE/wp_pilot24917_v.home")"
check_eq "restore sets neutral blogname" 'WordPress' "$(cat "$STATE/wp_pilot24917_v.blogname")"
check_eq "restore sets whl_page" 'rqsecret' "$(cat "$STATE/wp_pilot24917_v.whl_page")"
check_eq "restore activates plugin" 'active' "$(cat "$STATE/wp_pilot24917_v.plugin_status")"
check "restore leaves sibling unchanged" "$BEFORE" "$(sib_fingerprint)"
check_grep "restore prints PASS build" 'PASS  build:' "$WORK/restore.out"

note "restore is idempotent (second run rc=0)"
bash "$OPS/case-ops.sh" s7h restore > "$WORK/restore2.out" 2>&1; rc=$?
check "restore second run" 0 "$rc"

note "restore detects a sibling change (expect rc=1 + loud ERROR)"
reset_dirty_vuln
STUB_MUTATE_SIBLING_ON_UPDATE=1 bash "$OPS/case-ops.sh" s7h restore > "$WORK/restore-sib.out" 2>&1; rc=$?
check "restore sibling changed -> fail" 1 "$rc"
check_grep "restore sibling change is loud" 'ERROR: sibling .* changed during restore' "$WORK/restore-sib.out"
check_grep "restore sibling change is FAIL" 'FAIL  sibling .* changed' "$WORK/restore-sib.out"

# --------------------------------------------------------------- teardown
note "teardown (expect rc=0, backend loopback, sibling unchanged)"
reset_ready
BEFORE=$(sib_fingerprint)
bash "$OPS/case-ops.sh" s7h teardown > "$WORK/teardown.out" 2>&1; rc=$?
check "teardown" 0 "$rc"
check_eq "teardown sets siteurl to backend" 'http://127.0.0.1:18830' "$(cat "$STATE/wp_pilot24917_v.siteurl")"
check_eq "teardown sets home to backend" 'http://127.0.0.1:18830' "$(cat "$STATE/wp_pilot24917_v.home")"
check "teardown leaves sibling unchanged" "$BEFORE" "$(sib_fingerprint)"
check_grep "teardown warns about backend port" 'WARNING: pilot-style teardown' "$WORK/teardown.out"

# ----------------------------------------------------------------- verify
note "verify ready state (expect rc=0, all PASS)"
reset_ready
bash "$OPS/case-ops.sh" s7h verify > "$WORK/verify-ok.out" 2>&1; rc=$?
check "verify ready" 0 "$rc"
check_grep "verify checks neutral title" 'PASS  home <title> carries neutral' "$WORK/verify-ok.out"
check_grep "verify checks RSS title" 'PASS  RSS .* carries neutral' "$WORK/verify-ok.out"
check_grep "verify checks sibling" 'PASS  sibling .* unchanged by verify' "$WORK/verify-ok.out"

note "verify with wrong home title B2 v (expect rc=1)"
reset_ready
STUB_HOME_TITLE='B2 v' bash "$OPS/case-ops.sh" s7h verify > "$WORK/verify-badtitle.out" 2>&1; rc=$?
check "verify wrong home title -> fail" 1 "$rc"
check_grep "verify reports B2 v leak" "FAIL  home <title> leaks artificial label" "$WORK/verify-badtitle.out"

note "verify with wrong RSS title B2 f (expect rc=1)"
reset_ready
STUB_FEED_TITLE='B2 f' bash "$OPS/case-ops.sh" s7h verify > "$WORK/verify-badfeed.out" 2>&1; rc=$?
check "verify wrong RSS title -> fail" 1 "$rc"
check_grep "verify reports B2 f RSS leak" "FAIL  RSS .* leaks artificial label" "$WORK/verify-badfeed.out"

note "verify with wrong blogname option (expect rc=1)"
reset_ready
printf 'B2 v' > "$STATE/wp_pilot24917_v.blogname"
bash "$OPS/case-ops.sh" s7h verify > "$WORK/verify-badblogname.out" 2>&1; rc=$?
check "verify wrong blogname -> fail" 1 "$rc"
check_grep "verify reports blogname FAIL" "FAIL  blogname=" "$WORK/verify-badblogname.out"

note "unknown token (expect rc=3)"
bash "$OPS/case-ops.sh" zzz verify > "$WORK/unknown.out" 2>&1; rc=$?
check "unknown token -> exit 3" 3 "$rc"
check_grep "unknown token message" "unknown case token 'zzz'" "$WORK/unknown.out"

# ------------------------------------------------------------- scan-labels
note "scan-labels clean (expect rc=0)"
bash "$OPS/scan-labels.sh" 'http://case-s7h.lab.test:18080/' > "$WORK/scan-clean.out" 2>&1; rc=$?
check "scan-labels clean" 0 "$rc"
check_grep "scan-labels clean result" 'RESULT: PASS' "$WORK/scan-clean.out"
check_grep "scan-labels scanned RSS" 'scan-labels: WordPress detected; feed =' "$WORK/scan-clean.out"

note "scan-labels body hit B2 v (expect rc=1)"
STUB_HOME_TITLE='B2 v' bash "$OPS/scan-labels.sh" 'http://case-s7h.lab.test:18080/' > "$WORK/scan-b2v.out" 2>&1; rc=$?
check "scan-labels B2 v -> fail" 1 "$rc"
check_grep "scan-labels reports B2 v" 'B2 v' "$WORK/scan-b2v.out"

note "scan-labels feed hit B2 f (expect rc=1)"
STUB_FEED_TITLE='B2 f' bash "$OPS/scan-labels.sh" 'http://case-s7h.lab.test:18080/' > "$WORK/scan-b2f.out" 2>&1; rc=$?
check "scan-labels B2 f -> fail" 1 "$rc"
check_grep "scan-labels reports B2 f" 'B2 f' "$WORK/scan-b2f.out"

note "scan-labels title-only token 'vuln' (expect rc=1)"
STUB_HOME_TITLE='vuln' bash "$OPS/scan-labels.sh" 'http://case-s7h.lab.test:18080/' > "$WORK/scan-vuln.out" 2>&1; rc=$?
check "scan-labels title vuln -> fail" 1 "$rc"
check_grep "scan-labels reports title vuln" 'title patterns' "$WORK/scan-vuln.out"

note "scan-labels title-only token 'fixed' inside title (expect rc=1)"
STUB_HOME_TITLE='WordPress - fixed' bash "$OPS/scan-labels.sh" 'http://case-s7h.lab.test:18080/' > "$WORK/scan-fixed.out" 2>&1; rc=$?
check "scan-labels title fixed -> fail" 1 "$rc"

note "scan-labels with 421 response (expect rc=0, WARN non-2xx)"
STUB_FORCE_CODE=421 STUB_FORCE_BODY='421 Misdirected Request' \
  bash "$OPS/scan-labels.sh" 'http://case-s7h.lab.test:18080/' > "$WORK/scan-421.out" 2>&1; rc=$?
check "scan-labels 421 does not crash" 0 "$rc"
check_grep "scan-labels 421 reports code" 'GET / -> 421' "$WORK/scan-421.out"
check_grep "scan-labels 421 warns non-2xx" 'WARN GET / -> 421' "$WORK/scan-421.out"

note "scan-labels custom pattern override (expect rc=1 on custom token)"
STUB_HOME_TITLE='HELLO-CUSTOM' ARMU_SCAN_PATTERNS='HELLO-CUSTOM' \
  bash "$OPS/scan-labels.sh" 'http://case-s7h.lab.test:18080/' > "$WORK/scan-custom.out" 2>&1; rc=$?
check "scan-labels custom pattern -> fail" 1 "$rc"

printf '\n================ RESULT ================\n'
printf 'PASS=%s FAIL=%s\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
