#!/usr/bin/env python3
"""In 6 phương pháp v1 (offline, dữ liệu đã đóng băng) cho một ca.

Usage:
    python3 demo/6methods.py CVE-2024-10924__9_1_1_1_2fa_off
    python3 demo/6methods.py                 # liệt kê case_id có sẵn
"""
import json, sys, os

PRED = "experiments/fusion-v2/baseline/baseline-v1-n65/predictions.json"
GT = {
    "CVE-2024-10924__9_1_1_1_2fa_off": "Not Applicable (NA-b: 2FA off)",
    "CVE-2024-10924__9_1_1_1_2fa_on": "Applicable",
    "CVE-2021-41773__weakened_249": "Applicable",
    "CVE-2021-41773__default_249": "Not Applicable (NA-b: default deny)",
    "CVE-2021-41773__fixed_251": "Not Applicable (NA-a: patched)",
    "CVE-2021-24917__vuln": "Applicable",
    "CVE-2021-24917__fixed": "Not Applicable (NA-a: patched)",
}

def main():
    if not os.path.exists(PRED):
        print(f"không thấy {PRED}"); sys.exit(1)
    d = json.load(open(PRED))
    methods = d["methods"]
    if len(sys.argv) < 2:
        print("case_id có sẵn (ví dụ):")
        for cid in sorted(GT): print("  ", cid)
        sys.exit(0)
    cid = sys.argv[1]
    if cid not in methods["cpe_only"]:
        print(f"case_id '{cid}' không có trong dữ liệu. Chạy không tham số để xem danh sách."); sys.exit(2)
    print(f"case: {cid}")
    print(f"GT  : {GT.get(cid, '?')}\n")
    order = ["cpe_only", "advisory_only", "patch_only", "advisory_observed", "fusion", "nuclei_only"]
    for m in order:
        print(f"  {m:18} {methods[m][cid]}")

if __name__ == "__main__":
    main()
