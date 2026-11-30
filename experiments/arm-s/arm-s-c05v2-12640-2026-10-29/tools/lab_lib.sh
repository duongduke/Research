#!/bin/bash
# Local helper for the C-05 v2 validation run. No secrets in this file:
# the VM password is supplied through SSHPASS in the caller's environment only.
set -uo pipefail

export RUN_DIR="/mnt/d/ADMIN/Documents/do_an_tot_nghiep/experiments/arm-s/arm-s-c05v2-12640-2026-10-29"
export VM="labtest@192.168.153.141"
export RUN_ID="arm-s-c05v2-12640-2026-10-29"
export RUN_ROOT="/tmp/rc12640-v2/${RUN_ID}"
export VM_TOOLS="/tmp/arm-s-c05v2-tools"
export CASE143="CVE-2020-12640__config_on_vuln"
export CASE144="CVE-2020-12640__config_on_fixed"
export IMG143="roundcube/roundcubemail:1.4.3-apache"
export IMG144="roundcube/roundcubemail:1.4.4-apache"
export DIG143="sha256:0ee2f1b7a008b719ec8e0a36020e9a4e773acc5ca9dde787742e180d7c78628c"
export DIG144="sha256:de8facfa45587614756327fb6e47e866a2faf9e111f6afa60568e51ab45357cc"

# rec <record_id> <case_id> <fact_group> <channel> <remote command> [extra collect.py args...]
rec() {
  local rid="$1" case="$2" group="$3" chan="$4" cmd="$5"
  shift 5
  python3 "$RUN_DIR/tools/collect.py" \
    --record-id "$rid" --case-id "$case" --fact-group "$group" \
    --channel "$chan" --cmd "$cmd" "$@"
}

# sshx <shell command on vm>   (raw, no record — only for read-only probing while building commands)
sshx() {
  sshpass -e ssh -o StrictHostKeyChecking=no -o PreferredAuthentications=password \
    -o PubkeyAuthentication=no "$VM" -- "$1"
}
