#!/usr/bin/env python3
"""Pilot runner — 5 offline Baselines on the *new* ingress captures (2026-11-06).

Pilot-local driver.  It **reuses** the frozen method implementations
(``experiments/methods/methods.py`` + ``harness.py``) and the frozen reference
inputs (mapping ``02eede51…``, snapshot, patch ranges).  It does **not** edit
any frozen artifact, does not read a historical prediction, and does not touch
the N=65 benchmark inputs/results.

What is new here is only the *evidence*: two case observation records extracted
from the 2026-11-06 captures that went through the pilot ingress
(``127.0.0.1:18029`` / ``:18030``).  Same extraction rules the mapping declares
(``Stable tag`` for E5, HTTP status+Location for the redirect probe).

Outputs (written next to this script):
  * ``pilot-observations-2026-11-06.json``  — the two observation records
  * ``pilot-methods-2026-11-06.json``       — one record per method × case
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

PILOT = Path(__file__).resolve().parent                      # …/pilot-24917-results-2026-11-06
PILOT_ROOT = PILOT.parent                                    # …/ingress-pilot-24917-2026-11-06
WS = PILOT.parents[3]                                        # workspace root
METHODS = WS / "experiments" / "methods"
CAPTURE = PILOT_ROOT / "capture-2026-11-06"

sys.path.insert(0, str(METHODS))
import harness as H          # noqa: E402
import methods as M          # noqa: E402

CAPTURE_REL = "experiments/fusion-v2/ingress-pilot-24917-2026-11-06/capture-2026-11-06"

RE_README = re.compile(r"Stable tag:\s*([0-9][0-9A-Za-z.\-]*)")
RE_STATUS = re.compile(r"HTTP/1\.[01]\s+(\d{3})")
RE_LOCATION = re.compile(r"^Location:\s*(\S+)\s*$", re.M | re.I)

CASES = {
    "CVE-2021-24917__vuln": {"port": 18029, "version": "1.9"},
    "CVE-2021-24917__fixed": {"port": 18030, "version": "1.9.1"},
}


def text(name: str) -> str:
    return (CAPTURE / name).read_text(encoding="utf-8", errors="replace")


def build_observations() -> dict:
    cases: dict = {}
    for case_id, meta in CASES.items():
        port = meta["port"]
        readme_hdr = text(f"{port}-readme.hdr")
        readme_body = text(f"{port}-readme.body")
        login_hdr = text(f"{port}-wplogin.hdr")

        readme_status = int(RE_STATUS.search(readme_hdr).group(1))
        tag = RE_README.search(readme_body)
        if readme_status != 200 or not tag:
            version_record = {
                "probe_id": "observe_plugin_readme_version",
                "condition_id": "p_version_observed",
                "kind": "build",
                "validation_status": "verified",
                "observed": False,
                "artifact_ref": f"{CAPTURE_REL}/{port}-readme.hdr",
                "artifact_section": None,
                "artifact_line": f"HTTP/1.1 {readme_status}",
                "extraction_rule": RE_README.pattern,
                "value_kind": "version",
                "identity_text": None,
                "version": None,
                "version_status": "not_observed",
                "predicate_value": None,
                "predicate_reason": (
                    f"readme probe returned HTTP {readme_status} without a parseable "
                    f"'Stable tag:' token -> Unknown (mapping ambiguity_when) "
                    f"({CAPTURE_REL}/{port}-readme.hdr)"
                ),
            }
        else:
            version = tag.group(1)
            version_record = {
                "probe_id": "observe_plugin_readme_version",
                "condition_id": "p_version_observed",
                "kind": "build",
                "validation_status": "verified",
                "observed": True,
                "artifact_ref": f"{CAPTURE_REL}/{port}-readme.body",
                "artifact_section": None,
                "artifact_line": f"Stable tag: {version}",
                "extraction_rule": RE_README.pattern,
                "value_kind": "version",
                "identity_text": f"wps-hide-login {version}",
                "version": version,
                "version_status": "observed",
                "predicate_value": True,
                "predicate_reason": (
                    f"observed version token '{version}' in the readme.txt served through the "
                    f"pilot ingress ({CAPTURE_REL}/{port}-readme.body)"
                ),
            }

        login_status = int(RE_STATUS.search(login_hdr).group(1))
        location_match = RE_LOCATION.search(login_hdr)
        location = location_match.group(1) if location_match else None
        off_login = bool(location) and "/wp-login.php" not in location
        redirect_record = {
            "probe_id": "probe_secret_login_redirect",
            "condition_id": "p_secret_login_configured",
            "kind": "precondition",
            "validation_status": "verified",
            "observed": True,
            "artifact_ref": f"{CAPTURE_REL}/{port}-wplogin.hdr",
            "artifact_section": None,
            "artifact_line": f"HTTP/1.1 {login_status}",
            "extraction_rule": RE_STATUS.pattern,
            "value_kind": "redirect_off_login",
            "location": location,
            "version": None,
            "version_status": "not_observed",
            "predicate_value": True if (300 <= login_status < 400 and off_login) else None,
            "predicate_reason": (
                f"HTTP {login_status} redirect to '{location}', which is not /wp-login.php -> "
                f"the default login is hidden ({CAPTURE_REL}/{port}-wplogin.hdr)"
                if (300 <= login_status < 400 and off_login)
                else f"HTTP {login_status} / Location '{location}' does not establish a "
                     f"hidden login page -> Unknown (mapping ambiguity_when)"
            ),
        }

        cases[case_id] = {
            "cve_id": "CVE-2021-24917",
            "artifact_state_key": meta["version"],
            "observations": [version_record, redirect_record],
            "unobserved": [],
        }

    return {
        "schema": "pilot-armu-ingress-observations/1",
        "generated_utc_note": "2026-11-06",
        "purpose": (
            "Arm-U ingress pilot evidence for CVE-2021-24917. Same extraction rules as the "
            "frozen mapping declares; NEW captures through 127.0.0.1:18029/18030 only. "
            "This file is method input, NOT ground truth."
        ),
        "capture_dir": CAPTURE_REL,
        "cases": cases,
    }


def main() -> int:
    mapping_info = H.load_mapping()                    # hash-pinned (D-059 02eede51…)
    snapshot_info = H.load_snapshot()                  # manifest-verified
    cases_doc = H.load_json(H.DATA_DIR / "cases.json")
    advisory = H.load_json(H.DATA_DIR / "advisory_ranges.json")["cves"]
    patch = H.load_patch_ranges()["cves"]
    observations = build_observations()
    (PILOT / "pilot-observations-2026-11-06.json").write_text(
        json.dumps(observations, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")

    cases = [c for c in cases_doc["cases"] if c["cve_id"] == "CVE-2021-24917"]
    assert len(cases) == 2, cases

    ctx = H.build_context(mapping_info["mapping"], snapshot_info["snapshot"], advisory,
                          observations["cases"], cases, patch)

    out = {"mapping_sha256": mapping_info["sha256"],
           "snapshot_manifest_ok": snapshot_info.get("verified"),
           "capture_dir": CAPTURE_REL,
           "records": []}
    for case in cases:
        view = H.case_view(case)
        for method in ("cpe_only", "advisory_only", "patch_only", "advisory_observed", "fusion"):
            rec = M.run_method(method, view, ctx)
            out["records"].append({
                "case_id": case["case_id"],
                "method": method,
                "prediction": rec["prediction"],
                "reasons": rec.get("reasons"),
                "evidence": rec.get("evidence"),
                "provenance": rec.get("provenance"),
            })
    (PILOT / "pilot-methods-2026-11-06.json").write_text(
        json.dumps(out, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")

    print(json.dumps([{k: r[k] for k in ("case_id", "method", "prediction")} for r in out["records"]],
                     indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
