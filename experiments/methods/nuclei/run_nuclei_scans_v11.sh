#!/usr/bin/env bash
# run_nuclei_scans_v11.sh — D-049 level-3 `nuclei_only` scan driver (2026-10-28)
#
# Runs **one public ProjectDiscovery exploit-shaped template per benchmark case**
# against that case's lab deployment, on the lab VM, **loopback only**.
#
# Authorization: D-049 (ACCEPTED 2026-10-28) authorizes the 12 exploit-shaped
# templates against **our own disposable lab containers only**. This is a
# controlled max-capability measurement, not an assessment of a real target.
#
# Safety boundary (hard):
#   * every target is http://127.0.0.1:<port> on the lab VM (loopback);
#   * `-ni` disables interactsh (no out-of-band callbacks leave the VM);
#     `-nh` disables the httpx pre-flight; `-duc` disables the update check;
#   * state changes needed by a case (plugin activation, 2FA toggle, installer
#     presence) are made by the companion scripts in this folder and are REVERTED
#     after the scan (see NOTE-d049-nuclei-v11-2026-10-28.md).
#
# Usage (on the lab VM):  bash run_nuclei_scans_v11.sh <group>
#   group = one of the STAGE variables below (default: all_newvm).
#   Output: ~/nuclei-v11/scans/<case_id>/{nuclei.jsonl,nuclei.log,rc.txt,cmd.txt}
set -uo pipefail

BASE="${BASE:-$HOME/nuclei-pinned}"
TPL_SHA="ecfecad2dec6d5d0ea506b8a3329f0e5a0f792f5"
TPL="$BASE/nuclei-templates-$TPL_SHA"
NUCLEI="$BASE/nuclei"
OUT="${OUT:-$HOME/nuclei-v11/scans}"
mkdir -p "$OUT"

# case_id | template path (relative to the templates snapshot) | loopback port
STAGE_1='
CVE-2018-7600__vuln|http/cves/2018/CVE-2018-7600.yaml|8903
CVE-2018-7600__fixed|http/cves/2018/CVE-2018-7600.yaml|8904
CVE-2018-7602__vuln|http/cves/2018/CVE-2018-7602.yaml|8911
CVE-2018-7602__fixed|http/cves/2018/CVE-2018-7602.yaml|8912
CVE-2019-6340__rest_on_869|http/cves/2019/CVE-2019-6340.yaml|8083
CVE-2019-6340__rest_on_8610_fixed|http/cves/2019/CVE-2019-6340.yaml|8084
CVE-2020-12641__config_off|http/cves/2020/CVE-2020-12641.yaml|8841
CVE-2021-42013__vuln|http/cves/2021/CVE-2021-42013.yaml|8860
CVE-2021-42013__fixed|http/cves/2021/CVE-2021-42013.yaml|8861
CVE-2023-28121__vuln|http/cves/2023/CVE-2023-28121.yaml|8830
CVE-2023-28121__fixed|http/cves/2023/CVE-2023-28121.yaml|8831
CVE-2023-3460__vuln|http/cves/2023/CVE-2023-3460.yaml|8830
CVE-2023-3460__fixed|http/cves/2023/CVE-2023-3460.yaml|8831
CVE-2024-10924__9_1_1_1_2fa_on|http/cves/2024/CVE-2024-10924.yaml|8081
CVE-2024-10924__9_1_2_2fa_on_fixed|http/cves/2024/CVE-2024-10924.yaml|8082
'

# stage 2: requires a temporary state change (plugin active / 2FA off /
# installer present / drupal module state) done by the companion scripts.
STAGE_2='
CVE-2020-25213__vuln|http/cves/2020/CVE-2020-25213.yaml|8830
CVE-2020-25213__fixed|http/cves/2020/CVE-2020-25213.yaml|8831
CVE-2023-32243__vuln|http/cves/2023/CVE-2023-32243.yaml|8830
CVE-2023-32243__fixed|http/cves/2023/CVE-2023-32243.yaml|8831
CVE-2024-28000__vuln|http/cves/2024/CVE-2024-28000.yaml|8830
CVE-2024-28000__fixed|http/cves/2024/CVE-2024-28000.yaml|8831
CVE-2024-10924__9_1_1_1_2fa_off|http/cves/2024/CVE-2024-10924.yaml|8081
CVE-2020-12641__config_on_vuln|http/cves/2020/CVE-2020-12641.yaml|8841
CVE-2020-12641__config_on_fixed|http/cves/2020/CVE-2020-12641.yaml|8842
CVE-2019-6340__rest_off_jsonapi_on_869|http/cves/2019/CVE-2019-6340.yaml|8083
CVE-2019-6340__both_off_869|http/cves/2019/CVE-2019-6340.yaml|8083
'

group="${1:-stage1}"
case "$group" in
  stage1) SCANS="$STAGE_1" ;;
  stage2) SCANS="$STAGE_2" ;;
  *) echo "unknown group: $group" >&2; exit 2 ;;
esac

# NB: the loop reads the table from a here-string and nuclei's stdin is /dev/null —
# otherwise nuclei consumes the remaining table lines as target input.
while IFS='|' read -r case_id tpl_rel port; do
  [ -z "${case_id// }" ] && continue
  tpl="$TPL/$tpl_rel"
  d="$OUT/$case_id"
  mkdir -p "$d"
  url="http://127.0.0.1:$port"
  echo "[scan] $case_id -> $url ($tpl_rel)"
  printf '%s -u %s -t %s -jsonl -o %s -nc -duc -ni -nh -timeout 10 -retries 1 -rl 5 -stats=false\n' \
      "$NUCLEI" "$url" "$tpl" "$d/nuclei.jsonl" > "$d/cmd.txt"
  "$NUCLEI" -u "$url" -t "$tpl" \
      -jsonl -o "$d/nuclei.jsonl" \
      -nc -duc -ni -nh \
      -timeout 10 -retries 1 -rl 5 \
      -stats=false \
      </dev/null \
      > "$d/nuclei.log" 2>&1
  echo $? > "$d/rc.txt"
  python3 - "$d/nuclei.log" "$d/rc.txt" <<'PY'
import sys, pathlib
log = pathlib.Path(sys.argv[1]).read_text(errors="replace")
rc = pathlib.Path(sys.argv[2]).read_text().strip()
hit = "No results found" not in log
print(f"       rc={rc} matched={'yes' if hit else 'no'}")
PY
done <<< "$SCANS"

echo "[done] outputs under $OUT"
