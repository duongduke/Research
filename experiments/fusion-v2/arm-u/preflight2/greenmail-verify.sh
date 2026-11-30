#!/usr/bin/env bash
# Arm U / D-079 Phase B — per-case mailbox verification against armu-greenmail.
#
# For each Roundcube case: read-only IMAP LOGIN, send ONE benign message, read it
# back from that case's mailbox, and confirm a foreign case's subject is NOT in
# this mailbox (isolation). No exploit, no attachment, no mutation beyond the one
# benign message.
set -uo pipefail

ROOT=${ARMU_CLONE_ROOT:-$HOME/armu-phase2}
OUT=$ROOT/preflight2/greenmail
CRED=$ROOT/armu-greenmail.env
HELPER=$ROOT/preflight2/mailcheck.php
RUNNER_CT=${ARMU_GREENMAIL_PROBE_CONTAINER:-armu-8a9}
TOKENS="8a9 a4g c4e e5d g6p nnc s75 v5c"

mkdir -p "$OUT"
set -a; . "$CRED"; set +a

run_helper() { # token mode subject [to]
  local t=$1 mode=$2 subject=$3 to=${4:-}
  docker exec -i \
    -e ARMU_GM_MODE -e ARMU_GM_USER -e ARMU_GM_PASS \
    -e ARMU_GM_SUBJECT -e ARMU_GM_TO -e ARMU_GM_HOST -e ARMU_GM_PORT -e ARMU_GM_SMTP \
    "$RUNNER_CT" php < "$HELPER"
}

export ARMU_GM_HOST=armu-greenmail ARMU_GM_PORT=3143 ARMU_GM_SMTP=3025

list=($TOKENS)
n=${#list[@]}
for i in "${!list[@]}"; do
  t=${list[$i]}
  foreign=${list[$(((i + 1) % n))]}
  uv="ARMU_GREENMAIL_USER_$t"; pv="ARMU_GREENMAIL_PASS_$t"
  export ARMU_GM_USER="${!uv}" ARMU_GM_PASS="${!pv}"
  export ARMU_GM_TO="${!uv}@localhost"
  subj="armu-probe-$t"
  fsubj="armu-probe-$foreign"

  export ARMU_GM_SUBJECT="$subj"
  export ARMU_GM_MODE=login ARMU_GM_TO=
  run_helper "$t" login "$subj" > "$OUT/$t-login.txt" 2>&1
  echo "login rc=$? $t: $(cat "$OUT/$t-login.txt")"

  export ARMU_GM_MODE=send ARMU_GM_TO="${!uv}@localhost"
  run_helper "$t" send "$subj" "${!uv}@localhost" > "$OUT/$t-send.txt" 2>&1
  echo "send  rc=$? $t: $(cat "$OUT/$t-send.txt")"

  export ARMU_GM_MODE=verify ARMU_GM_TO=
  run_helper "$t" verify "$subj" > "$OUT/$t-verify.txt" 2>&1
  echo "verify rc=$? $t: $(cat "$OUT/$t-verify.txt")"

  export ARMU_GM_SUBJECT="$fsubj"
  run_helper "$t" verify "$fsubj" > "$OUT/$t-isolation.txt" 2>&1
  echo "iso   rc=$? $t: $(cat "$OUT/$t-isolation.txt")"
done
