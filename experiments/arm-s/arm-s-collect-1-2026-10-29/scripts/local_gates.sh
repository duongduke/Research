#!/bin/bash
# Local (workspace) reuse-gate records: they verify the reused archive artifact bytes and
# the state claims used by reuse rows. Executed on the workspace host, NOT on the lab VM;
# cmd.txt records that fact. No lab state is touched.
set -u
R="$(cd "$(dirname "$0")/.." && pwd)"
UTCS() { date -u +%Y-%m-%dT%H:%M:%SZ; }
UTCI() { date -u +%Y%m%dT%H%M%SZ; }
rec() { # rec <key> <cmd>
  local key="$1" cmd="$2" t d
  t=$(UTCI); d="$R/records/${key}__${t}"; mkdir -p "$d"
  UTCS > "$d/utc_start.txt"
  { echo "target=WORKSPACE(host,not-lab-vm)"; echo "argv=$cmd"; } > "$d/cmd.txt"
  ( cd "$R/../../.." && bash -c "$cmd" ) > "$d/stdout.txt" 2> "$d/stderr.txt"; echo $? > "$d/rc.txt"
  UTCS > "$d/utc_end.txt"; echo "  $key rc=$(cat $d/rc.txt)"
}

rec "CVE-2017-1001000__vuln__p_rest_reachable__artifact_gate__standalone" \
  "f=experiments/methods/captures-v2/CVE-2017-1001000/8711-wp471-GET-rest-route-index-SUPPLEMENTARY.txt; sha256sum \$f; grep -c '\"routes\"' \$f; grep -m1 '^HTTP/' \$f"
rec "CVE-2017-1001000__fixed__p_rest_reachable__artifact_gate__standalone" \
  "f=experiments/methods/captures-v2/CVE-2017-1001000/8712-wp472-GET-rest-route-index-SUPPLEMENTARY.txt; sha256sum \$f; grep -c '\"routes\"' \$f; grep -m1 '^HTTP/' \$f"
rec "CVE-2023-3460__vuln__p_open_registration_form__artifact_gate__standalone" \
  "f=experiments/methods/captures-v2/CVE-2023-3460/8830-um266-GET-register-page.txt; sha256sum \$f; grep -m1 '^HTTP/' \$f; grep -c 'um-form' \$f; grep -c 'user_login-7' \$f; grep -c '_wpnonce' \$f"
rec "CVE-2023-3460__fixed__p_open_registration_form__artifact_gate__standalone" \
  "f=experiments/methods/captures-v2/CVE-2023-3460/8831-um267-GET-page_id6-AS-SPECIFIED.txt; sha256sum \$f; grep -m1 '^HTTP/' \$f; grep -c 'um-form' \$f; grep -c 'user_login-7' \$f; grep -c '_wpnonce' \$f"
rec "CVE-2023-6553__1_3_7_active__state_gate__standalone" \
  "f=experiments/methods/nuclei/scans-v12/CVE-2023-6553__1_3_7_active/_state-before.txt; sha256sum \$f; grep -E 'version:|backup-heart|Stable tag|STATE_VALID' \$f; sha256sum experiments/methods/nuclei/scans-v12/_6553-files-before.txt; grep -E 'Stable tag' experiments/methods/nuclei/scans-v12/_6553-files-before.txt"
rec "CVE-2023-6553__1_3_7_inactive__state_gate__standalone" \
  "ls -la experiments/methods/nuclei/scans-v12/ | grep 6553; grep -m1 'artifact_state_note' notes/collector-mapping-30cve.md"
rec "CVE-2020-12625__1_4_3__version_reuse_source__standalone" \
  "f=experiments/pilot-3cve/artifacts/http-verification.txt; sha256sum \$f; grep -n -i -m3 'CHANGELOG\\|RELEASE\\|roundcube' \$f"
rec "CVE-2020-12640__config_off__preflight_records__standalone" \
  "ls -d experiments/arm-s/arm-s-preflight-6case-2026-10-29/records/CVE-2020-12640__config_off* | sed 's|.*/||'; echo ---; sha256sum experiments/arm-s/arm-s-preflight-6case-2026-10-29/MANIFEST.json"
