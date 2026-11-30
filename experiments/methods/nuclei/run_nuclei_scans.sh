#!/usr/bin/env bash
# run_nuclei_scans.sh — D-044 step 3 `nuclei_only` scan driver (2026-10-27)
#
# Runs **one public ProjectDiscovery detection template per benchmark case**
# against the case's lab deployment, on the lab VM, **loopback only**.
#
# Safety boundary (hard):
#   * every target is http://127.0.0.1:<port> on the lab VM (loopback);
#   * only templates that are read-only / non-destructive are listed here
#     (no code execution, no file write, no user/credential/config change);
#     the 12 exploit-shaped templates of the coverage set are NOT run;
#   * `-ni` disables interactsh (no out-of-band callbacks leave the VM);
#     `-nh` disables the httpx pre-flight (keeps the scan to the given URL);
#     `-duc` disables the template update check (the snapshot is pinned).
#
# Usage (on the lab VM):  bash run_nuclei_scans.sh
# Inputs (pinned, already on the VM): ~/nuclei-pinned/nuclei (v3.11.1),
#   ~/nuclei-pinned/nuclei-templates-<SHA>/ (public templates snapshot).
# Output: ~/nuclei-pinned/scans/<case_id>/{nuclei.jsonl,nuclei.log,rc.txt}
set -uo pipefail

BASE="${BASE:-$HOME/nuclei-pinned}"
TPL_SHA="ecfecad2dec6d5d0ea506b8a3329f0e5a0f792f5"
TPL="$BASE/nuclei-templates-$TPL_SHA"
NUCLEI="$BASE/nuclei"
OUT="$BASE/scans"
mkdir -p "$OUT"

# case_id | template path (relative to the templates snapshot) | loopback port
# One line per scanned case.  The case -> target mapping comes from the case
# registry (`experiments/26cve/CVE-*/README.md`) and the stack compose files.
SCANS='
CVE-2014-3704__vuln|http/cves/2014/CVE-2014-3704.yaml|8901
CVE-2014-3704__fixed|http/cves/2014/CVE-2014-3704.yaml|8902
CVE-2019-10692__vuln|http/cves/2019/CVE-2019-10692.yaml|8830
CVE-2019-10692__fixed|http/cves/2019/CVE-2019-10692.yaml|8831
CVE-2021-24917__vuln|http/cves/2021/CVE-2021-24917.yaml|8830
CVE-2021-24917__fixed|http/cves/2021/CVE-2021-24917.yaml|8831
CVE-2022-21661__vuln|http/cves/2022/CVE-2022-21661.yaml|8131
CVE-2022-21661__fixed|http/cves/2022/CVE-2022-21661.yaml|8132
CVE-2023-2745__vuln|http/cves/2023/CVE-2023-2745.yaml|8721
CVE-2023-2745__fixed|http/cves/2023/CVE-2023-2745.yaml|8722
CVE-2023-6553__1_3_8_active_fixed|http/cves/2023/CVE-2023-6553.yaml|8930
CVE-2023-23752__4_2_7_default|http/cves/2023/CVE-2023-23752.yaml|8920
CVE-2023-23752__4_2_8_default_fixed|http/cves/2023/CVE-2023-23752.yaml|8921
'

# NB: the loop reads the table from a here-string and nuclei's stdin is /dev/null —
# otherwise nuclei consumes the remaining table lines as target input.
while IFS='|' read -r case_id tpl_rel port; do
  [ -z "${case_id// }" ] && continue
  tpl="$TPL/$tpl_rel"
  d="$OUT/$case_id"
  mkdir -p "$d"
  url="http://127.0.0.1:$port"
  echo "[scan] $case_id -> $url ($tpl_rel)"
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
