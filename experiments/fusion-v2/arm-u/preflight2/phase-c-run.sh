#!/usr/bin/env bash
# Arm U / D-079 execution-plan Phase C — re-run the changed preflight items into
# a NEW evidence directory (arm-u/preflight2). Does NOT run resolve-manual.py.
set -uo pipefail

ROOT=${ARMU_CLONE_ROOT:-$HOME/armu-phase2}
OPS=$ROOT/ops
OUT=$ROOT/preflight2
mkdir -p "$OUT/items" "$OUT/logs"
set -a
. "$ROOT/lab.env"
. "$ROOT/armu-greenmail.env"
set +a
export ARMU_CLONE_ROOT=$ROOT
export ARMU_INGRESS_CONF=$ROOT/nginx-ingress-all.conf
export ARMU_PREFLIGHT_DIR=$OUT/items
export ARMU_PREFLIGHT_EVIDENCE=$OUT/preflight-evidence.json
export ARMU_EVIDENCE_REF_PREFIX=arm-u/preflight2/items
cd "$OPS"

run() { # logname, args...
  local log=$1; shift
  { echo "== preflight-run $*"; ./preflight-run.sh "$@" 2>&1; echo "rc=$?"; } \
    | tee "$OUT/logs/$log.log"
}

run priority            --priority
run plugin-list-state   --only wpcli_plugin_list --token wvn,584,ay4,kwf,285,m3s,w33,w8p
run drupal-field-config --only drupal_field_config --token mcv,38d,epb
run roundcube-config    --only roundcube_config
run plugin-header       --only wpcli_plugin_header --token m3s,w33,w8p
run drupal-version      --only docker_exec_version --token mcv,38d,epb
