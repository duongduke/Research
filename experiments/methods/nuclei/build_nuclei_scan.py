#!/usr/bin/env python3
"""build_nuclei_scan.py — build the frozen ``nuclei_only`` input (D-044 step 3).

Produces ``experiments/methods/data/nuclei_scan.json`` from

* ``experiments/methods/data/cases.json``  — the benchmark case list (labels are read
  only to count cases per CVE; **no label is copied into the scan input**);
* ``experiments/methods/nuclei/template_coverage.json`` — the reviewed per-CVE
  template coverage + safety classification (derived from the pinned templates
  snapshot, see ``experiments/methods/NOTE-nuclei-coverage-2026-10-27.md``);
* ``experiments/methods/nuclei/scans/<case_id>/nuclei.jsonl`` — the raw nuclei output
  of every scan that was actually run (presence of a JSON line = a match).

The rule encoded here (D-046): ``matched == True`` -> Applicable; anything else
(no template, template not runnable under the no-exploitation boundary, no match,
or the case's deployment state was not the labelled one) -> ``Unknown``.  The file
never contains ``Not Applicable`` and never copies a ground-truth label.

Usage:
    python3 build_nuclei_scan.py            # write data/nuclei_scan.json
    python3 build_nuclei_scan.py --check    # re-derive in memory and diff on disk
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent          # experiments/methods/nuclei
METHODS = HERE.parent                            # experiments/methods
REPO = METHODS.parent.parent

CASES = METHODS / "data" / "cases.json"
COVERAGE = HERE / "template_coverage.json"
SCANS = HERE / "scans"
OUT = METHODS / "data" / "nuclei_scan.json"
PINS = HERE / "pins.txt"

#: Fixed build stamp so the frozen file is byte-reproducible (``--check`` compares
#: a fresh in-memory build with the file on disk).
GENERATED_UTC = "2026-10-27T11:36:15Z"


def load_json(p: Path):
    return json.loads(Path(p).read_text(encoding="utf-8"))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_pins() -> dict:
    out = {}
    for line in PINS.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def scan_matches(case_id: str):
    """(matched, matched_at, template_ids, n_lines, artifact_ref) from the raw scan."""
    jl = SCANS / case_id / "nuclei.jsonl"
    if not jl.exists():
        return None
    lines = [ln for ln in jl.read_text(encoding="utf-8").splitlines() if ln.strip()]
    ids, urls = [], []
    for ln in lines:
        rec = json.loads(ln)
        ids.append(rec.get("template-id"))
        urls.append(rec.get("matched-at"))
    return {
        "matched": bool(lines),
        "matched_at": urls[0] if urls else None,
        "template_ids": ids,
        "n_result_lines": len(lines),
        "artifact_ref": str(jl.relative_to(REPO)),
    }


def build() -> dict:
    cases = load_json(CASES)["cases"]
    coverage = load_json(COVERAGE)
    pins = read_pins()

    per_cve = coverage["cves"]
    case_entries: dict = {}
    n_scanned = n_matched = n_state_invalid = 0

    for case in cases:
        cve = case["cve_id"]
        cid = case["case_id"]
        cov = per_cve[cve]
        entry = {
            "cve_id": cve,
            "template_ids": cov["template_ids"],
            "template_type": cov["template_type"],
            "template_artifact": cov["template_artifact"],
            "coverage_status": cov["coverage_status"],     # template_found / no_template
            "runnable": cov["runnable"],                    # False => exploit-shaped / not run
            "matched": False,
            "matched_at": None,
            "artifact_ref": None,
            "scan_status": None,
            "state_valid": None,
            "note": "",
        }
        if cov["coverage_status"] == "no_template":
            entry["scan_status"] = "not_scanned_no_template"
            entry["note"] = (
                "no ProjectDiscovery nuclei template for this CVE in the pinned snapshot "
                f"({coverage['templates_commit'][:12]}); the scanner is silent by construction "
                "-> Unknown (silence is not a safe verdict)"
            )
        elif not cov["runnable"]:
            entry["scan_status"] = "not_run_exploit_shape"
            entry["note"] = (
                f"template {cov['template_ids'][0]} exists but is exploit-shaped "
                f"({cov['safety_reason']}); it was NOT run under the no-exploitation boundary "
                "-> no scanner verdict -> Unknown"
            )
        else:
            res = scan_matches(cid)
            if res is None:
                entry["scan_status"] = "not_scanned_state_not_deployed"
                entry["state_valid"] = False
                entry["note"] = (
                    f"template {cov['template_ids'][0]} is runnable, but this case's deployment "
                    "state was not the one on the lab VM at scan time (a different build/state of "
                    f"the same stack was live: {cov.get('state_note') or 'n/a'}); not scanned "
                    "rather than scanned against the wrong state -> Unknown"
                )
            else:
                n_scanned += 1
                entry.update({
                    "matched": res["matched"],
                    "matched_at": res["matched_at"],
                    "artifact_ref": res["artifact_ref"],
                    "scan_status": "scanned",
                    "state_valid": cov.get("state_valid", True),
                    "template_ids": res["template_ids"] or cov["template_ids"],
                })
                if res["matched"]:
                    n_matched += 1
                if not cov.get("state_valid", True):
                    n_state_invalid += 1
                entry["note"] = cov["scan_note"] if res["matched"] else cov["scan_note_no_match"]
                entry["note"] += f" [matched={res['matched']}, result lines={res['n_result_lines']}]"
        case_entries[cid] = entry

    n_with = sum(1 for c in per_cve.values() if c["coverage_status"] == "template_found")
    out = {
        "schema": "rq-c1/nuclei-scan/1",
        "generated_utc": GENERATED_UTC,
        "purpose": (
            "Frozen input for the `nuclei_only` baseline (D-044 step 3 / D-046): one real "
            "ProjectDiscovery nuclei run per benchmark case with that CVE's public detection "
            "template, loopback only, no exploitation.  matched -> Applicable; everything else "
            "-> Unknown."
        ),
        "rule": {
            "matched_true": "Applicable",
            "matched_false_or_no_template_or_not_run": "Unknown",
            "never_emits": "Not Applicable",
        },
        "scanner": {
            "name": "ProjectDiscovery nuclei",
            "version": pins.get("nuclei_version"),
            "binary_sha256": pins.get("nuclei_binary_sha256"),
            "release_zip": pins.get("release_zip"),
            "release_zip_sha256": pins.get("release_zip_sha256"),
            "templates_commit": coverage["templates_commit"],
            "templates_tarball_sha256": pins.get("templates_tarball_sha256"),
            "templates_source": pins.get("templates_source"),
            "templates_snapshot_sha256": coverage["templates_snapshot_sha256"],
            "scan_flags": ["-jsonl", "-nc", "-duc", "-ni", "-nh", "-timeout 10", "-retries 1", "-rl 5", "-stats=false"],
            "safety_boundary": (
                "targets = http://127.0.0.1:<port> on the lab VM only; read-only / non-destructive "
                "templates only (no command execution, no file write, no user/credential/config "
                "change); -ni disables interactsh (no OOB callbacks); -nh disables the httpx preflight"
            ),
        },
        "coverage": {
            "n_cves": len(per_cve),
            "n_cves_with_template": n_with,
            "n_cves_without_template": len(per_cve) - n_with,
            "n_cves_runnable": sum(1 for c in per_cve.values() if c["runnable"]),
            "n_cves_not_run_exploit_shape": sum(
                1 for c in per_cve.values() if c["coverage_status"] == "template_found" and not c["runnable"]),
            "template_type_counts": {
                "payload": sum(1 for c in per_cve.values() if c["template_type"] == "payload"),
                "version_matcher": sum(1 for c in per_cve.values() if c["template_type"] == "version_matcher"),
            },
        },
        "run": {
            "n_cases": len(case_entries),
            "n_cases_scanned": n_scanned,
            "n_cases_matched": n_matched,
            "n_cases_scanned_state_invalid": n_state_invalid,
        },
        "cases": case_entries,
    }
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="re-derive and compare with the file on disk")
    args = ap.parse_args(argv)
    doc = build()
    text = json.dumps(doc, indent=1, ensure_ascii=False) + "\n"
    if args.check:
        if not OUT.exists():
            print(f"MISSING {OUT}")
            return 1
        if OUT.read_text(encoding="utf-8") != text:
            print(f"DRIFT: {OUT} differs from a fresh build")
            return 1
        print(f"OK {OUT} ({doc['run']['n_cases']} cases, {doc['run']['n_cases_matched']} matched)")
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(json.dumps({"out": str(OUT.relative_to(REPO)), "sha256": sha256_file(OUT),
                      "coverage": doc["coverage"], "run": doc["run"]}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
