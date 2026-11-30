#!/usr/bin/env python3
"""Pilot runner — `nuclei_only` on the native ingress scan (2026-11-06).

The rule is the frozen one (``methods.nuclei_only``): a template match ->
``Applicable``; silence -> ``Unknown`` (never ``Not Applicable``).  Only the
evidence is new: the native pinned nuclei v3.11.1 run from the scanner host
against the pilot ingress (``127.0.0.1:18029`` / ``:18030``), one template
``CVE-2021-24917.yaml`` (sha256 ``284256…``) per scan.

Writes ``pilot-nuclei-scan-2026-11-06.json`` (pilot-local input) and
``pilot-nuclei-method-2026-11-06.json`` (verdict records).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

PILOT = Path(__file__).resolve().parent
WS = PILOT.parents[3]
METHODS = WS / "experiments" / "methods"
sys.path.insert(0, str(METHODS))
import harness as H          # noqa: E402
import methods as M          # noqa: E402

NUCLEI_DIR_REL = "experiments/fusion-v2/ingress-pilot-24917-2026-11-06/pilot-24917-results-2026-11-06/nuclei-native"
CASES = {"CVE-2021-24917__vuln": 18029, "CVE-2021-24917__fixed": 18030}


def build_scan_doc() -> dict:
    doc = {
        "schema": "pilot-armu-ingress-nuclei-scan/1",
        "purpose": "native nuclei scan through the pilot ingress (one template per scan)",
        "scanner": {
            "name": "ProjectDiscovery nuclei",
            "version": "v3.11.1",
            "binary_sha256": "c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251",
            "templates_commit": "ecfecad2dec6d5d0ea506b8a3329f0e5a0f792f5",
            "template_id": "CVE-2021-24917",
            "template_sha256": "284256028761e20c97bad3ab670e6f1bd3d9e2a66cc4f897f2114fa467b6cd21",
            "scanner_host": "walkzz@192.168.153.136",
            "transport": "ssh tunnel -> labtest loopback ingress",
        },
        "cases": {},
    }
    for case_id, port in CASES.items():
        d = PILOT / "nuclei-native" / case_id
        rc = (d / "rc.txt").read_text(encoding="utf-8").strip()
        lines = [json.loads(x) for x in (d / "nuclei.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]
        matched = bool(lines)
        doc["cases"][case_id] = {
            "cve_id": "CVE-2021-24917",
            "template_ids": ["CVE-2021-24917"],
            "template_type": "payload",
            "template_artifact": "experiments/methods/nuclei/templates/CVE-2021-24917.yaml",
            "coverage_status": "template_found",
            "runnable": True,
            "matched": matched,
            "matched_at": lines[0].get("matched-at") if matched else None,
            "artifact_ref": f"{NUCLEI_DIR_REL}/{case_id}/nuclei.jsonl",
            "scan_status": f"scanned_pilot_ingress_rc{rc}",
            "state_valid": True,
            "note": (
                f"native nuclei v3.11.1 against http://127.0.0.1:{port} through the pilot ingress; "
                f"{len(lines)} result line(s)"
            ),
        }
    return doc


def main() -> int:
    mapping_info = H.load_mapping()
    snapshot_info = H.load_snapshot()
    cases_doc = H.load_json(H.DATA_DIR / "cases.json")
    advisory = H.load_json(H.DATA_DIR / "advisory_ranges.json")["cves"]
    patch = H.load_patch_ranges()["cves"]

    scan = build_scan_doc()
    (PILOT / "pilot-nuclei-scan-2026-11-06.json").write_text(
        json.dumps(scan, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")

    observations = json.loads((PILOT / "pilot-observations-2026-11-06.json").read_text(encoding="utf-8"))
    cases = [c for c in cases_doc["cases"] if c["cve_id"] == "CVE-2021-24917"]
    ctx = H.build_context(mapping_info["mapping"], snapshot_info["snapshot"], advisory,
                          observations["cases"], cases, patch, nuclei_scan=scan,
                          nuclei_scan_version="pilot-ingress-2026-11-06")

    records = []
    for case in cases:
        rec = M.run_method("nuclei_only", H.case_view(case), ctx)
        records.append({"case_id": case["case_id"], "method": "nuclei_only",
                        "prediction": rec["prediction"], "reasons": rec.get("reasons"),
                        "evidence": rec.get("evidence"), "provenance": rec.get("provenance")})
    out = {"mapping_sha256": mapping_info["sha256"],
           "nuclei_scan_input": "pilot-nuclei-scan-2026-11-06.json",
           "records": records}
    (PILOT / "pilot-nuclei-method-2026-11-06.json").write_text(
        json.dumps(out, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps([{k: r[k] for k in ("case_id", "method", "prediction")} for r in records], indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
