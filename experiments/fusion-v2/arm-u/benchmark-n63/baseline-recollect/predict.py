#!/usr/bin/env python3
"""predict.py — run the five non-nuclei baselines on the fresh observations.

What is fresh and what stays frozen
-----------------------------------
* **Fresh**: ``observations`` (E5/E6 evidence) extracted from this run's captures.
* **Frozen (unchanged, hash-verified on load)**: the collector mapping
  (``02eede51…``), both public-snapshot cohorts, ``advisory_ranges.json``,
  ``patch_ranges.json`` and the method/decision code (``methods.py`` /
  ``versioncmp.py``).

The methods receive the same label-free case view the frozen harness builds
(``harness.case_view``: case_id / cve_id / product_key / cpe_vendor_product /
identity_tokens / identity_family).  Labels are not read here at all — the
scoring step (:mod:`score`) attaches them after the predictions are written.
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
FUSION_ROOT = HERE.parents[2]
REPO = FUSION_ROOT.parents[1]
METHODS_DIR = REPO / "experiments" / "methods"
for _path in (REPO, FUSION_ROOT, METHODS_DIR, HERE):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import harness  # noqa: E402  (frozen loader + label-free case view)

#: The five B/P_i baselines.  ``nuclei_only`` is collected by its own runner
#: (separate scanner subprocess, separate scope table) — see nuclei_only_recollect.py.
FIVE_METHODS = ("cpe_only", "advisory_only", "patch_only", "advisory_observed", "fusion")

#: Provenance label for a re-collected observations input.  It is deliberately
#: *not* ``v10``/``v11``/``v12`` so a fresh record can never be mistaken for one
#: of the frozen scanner inputs.
RECOLLECT_SCAN_LABEL = "recollect-2026-11-12"


class PredictError(RuntimeError):
    """The frozen reference inputs or the cohort do not line up."""


def load_frozen_reference(*, verify_snapshot: bool = True) -> dict:
    """Hash-verified frozen reference inputs (mapping / snapshot / advisory / patch)."""
    mapping_info = harness.load_mapping()
    snapshot_info = harness.load_snapshot(verify=verify_snapshot)
    advisory = harness.load_json(harness.DATA_DIR / "advisory_ranges.json")["cves"]
    patch_info = harness.load_patch_ranges()
    return {
        "mapping": mapping_info,
        "snapshot": snapshot_info,
        "advisory_ranges": advisory,
        "patch_ranges": patch_info,
    }


def select_cases(cases_doc: dict, cohort: dict) -> list:
    """The 63 cohort cases, in cohort order, taken from the frozen ``cases.json``."""
    by_id = {case["case_id"]: case for case in cases_doc["cases"]}
    cohort_ids = [case["case_id"] for case in cohort["cases"]]
    missing = [case_id for case_id in cohort_ids if case_id not in by_id]
    if missing:
        raise PredictError(f"cohort case_ids missing from frozen cases.json: {missing}")
    extra = sorted(set(by_id) - set(cohort_ids))
    if not extra:
        raise PredictError("frozen cases.json has no cases outside the cohort — wrong file?")
    return [by_id[case_id] for case_id in cohort_ids]


def predict(cases: list, observations: dict, frozen: dict, *,
            methods=FIVE_METHODS, nuclei_scan: dict = None,
            scan_label: str = RECOLLECT_SCAN_LABEL) -> dict:
    """Run ``methods`` per case with the fresh observations + frozen reference."""
    ctx = harness.build_context(
        frozen["mapping"]["mapping"],
        frozen["snapshot"]["snapshot"],
        frozen["advisory_ranges"],
        observations["cases"],
        cases,
        frozen["patch_ranges"]["cves"],
        nuclei_scan,
        nuclei_scan_version=scan_label,
    )
    per_method, records = harness.predict_all(ctx, cases, methods=list(methods))
    counts = {method: {} for method in methods}
    for method, by_case in per_method.items():
        for prediction in by_case.values():
            counts[method][prediction] = counts[method].get(prediction, 0) + 1
    return {"per_method": per_method, "records": records, "prediction_counts": counts}


def prediction_table(cases: list, predictions: dict, extraction_report: dict) -> list:
    """One row per case: run status + the five predictions (the audited table)."""
    rows = []
    for case in cases:
        case_id = case["case_id"]
        report = (extraction_report.get("cases") or {}).get(case_id) or {}
        row = {
            "case_id": case_id,
            "cve_id": case["cve_id"],
            "app_group": report.get("app_group"),
            "run_status": report.get("status", "not_run"),
            "n_extracted_observations": report.get("n_extracted_observations", 0),
            "n_ran_no_evidence": report.get("n_ran_no_evidence", 0),
            "n_not_run_probes": report.get("n_not_run", 0),
        }
        for method in FIVE_METHODS:
            row[method] = (predictions["per_method"].get(method) or {}).get(case_id)
        rows.append(row)
    return rows


def table_tsv(rows: list) -> str:
    columns = ["case_id", "cve_id", "app_group", "run_status", "n_extracted_observations",
               "n_ran_no_evidence", "n_not_run_probes", *FIVE_METHODS]
    lines = ["\t".join(columns)]
    for row in rows:
        lines.append("\t".join(str(row.get(column, "")) for column in columns))
    return "\n".join(lines) + "\n"
