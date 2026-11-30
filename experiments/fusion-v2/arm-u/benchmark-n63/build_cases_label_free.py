#!/usr/bin/env python3
"""build_cases_label_free.py — the scanner-side **label-free** cases.json.

Why this file exists (D-087 §6 freeze hardening, 2026-11-12)
------------------------------------------------------------
The six baselines in ``experiments/methods/methods.py`` never read a label, a build
string or a config state: the whole method input is the label-free case view
(``harness.case_view`` = ``case_id / cve_id / product_key / cpe_vendor_product /
identity_tokens / identity_family``), and each method asserts
``_assert_label_free`` (:data:`methods.FORBIDDEN_CASE_KEYS`).  The file they are
fed, however, is the *full* ground-truth ``cases.json`` (``504ecf92…``), which
also carries ``ground_truth_label`` / ``label_branch`` / ``build`` /
``config_state`` / ``notes`` …  Carrying the full GT file to the scanner is a
possession-level leak even when the code never indexes those keys.

This builder derives the file the scanner should carry — a **drop-in subset** of
``cases.json`` that keeps ONLY the product-scope metadata a method may legally
see.  Nothing is interpreted and nothing is measured here: it copies values.

Input (read-only, hash-pinned)
------------------------------
* ``experiments/methods/data/cases.json`` — the frozen full GT file
  (sha256 ``504ecf92…``), evaluator-side; **never modified** by this builder.
* ``experiments/fusion-v2/arm-u/benchmark-n63/freeze-manifest-n63-2026-11-09.json``
  — the D-080 N=63 cohort manifest (sha256 ``0728dc9e…``): which 63 case_ids are
  the campaign cohort and which 2 ``CVE-2021-42013`` records were excluded.

Both are frozen anchors, so the label-free file never depends on the campaign
manifest that pins *it* (no hash cycle).

Output
------
``experiments/methods/data/cases-label-free.json`` — byte-deterministic
(``json.dumps(indent=1, sort_keys=True, ensure_ascii=False)`` + one trailing
newline; ``generated_at_utc`` is **copied** from the source file, never
wall-clock)::

    63 campaign-cohort records  campaign_cohort_status = "in_cohort"
     2 excluded CVE-2021-42013  campaign_cohort_status = "excluded_pending_equivalence"

Kept per record (the only keys a method may read)
-------------------------------------------------
``case_id``, ``cve_id``, ``product``, ``product_key``, ``cpe_vendor_product``,
``identity_tokens``, ``identity_family`` — plus the single cohort marker.

Stripped (evaluator-side GT / build / config / lab metadata)
------------------------------------------------------------
``ground_truth_label``, ``label``, ``label_branch``, ``label_source``, ``build``,
``vuln_build``, ``fixed_build``, ``config_state``, ``config_gated``, ``notes``,
``scenario_tags``, ``scenario_tags_provenance``, ``artifact_state_key``,
``access_model`` and every clone/port/container/gate/hostname key.  The builder
fails closed if any of them would be emitted.

The superset property: the 2 excluded ``CVE-2021-42013`` records are kept (and
marked) so the file stays a drop-in superset of the 63-case cohort — the
baseline collector's ``predict.select_cases`` requires the document to hold cases
outside the cohort.  The 5 non-scored records of ``cases.json`` (the 4
``CVE-2020-12640/12641`` ``config_on`` cases and ``CVE-2019-6341__unresolved``)
are **not** carried; they are neither in the cohort nor in the D-080 exclusion
list.

Usage::

    python3 experiments/fusion-v2/arm-u/benchmark-n63/build_cases_label_free.py
    ... [--out <path>] [--check]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

N63 = Path(__file__).resolve().parent
FUSION_ROOT = Path(__file__).resolve().parents[2]   # experiments/fusion-v2
REPO = FUSION_ROOT.parents[1]                      # workspace root
METHODS_DATA = REPO / "experiments" / "methods" / "data"

DEFAULT_OUT = METHODS_DATA / "cases-label-free.json"

#: The frozen full GT file this projection is derived from (D-030/D-037 chain).
CASES_JSON = METHODS_DATA / "cases.json"
CASES_JSON_SHA256 = "504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f"
#: The D-080 N=63 cohort manifest (which 63 cases + which 2 exclusions).
D080_MANIFEST = N63 / "freeze-manifest-n63-2026-11-09.json"
D080_SHA256 = "0728dc9efffb2db1eddaadc8b5eeb221619af9a83a6a8e8387a61c726270b551"

EXPECTED_N_COHORT = 63
EXPECTED_N_EXCLUDED = 2

#: The only case-level fields a baseline method may read (``harness.case_view``).
KEPT_FIELDS = (
    "case_id",
    "cve_id",
    "product",
    "product_key",
    "cpe_vendor_product",
    "identity_tokens",
    "identity_family",
)

#: Everything the full GT file carries that must never reach the scanner.
STRIPPED_FIELDS = (
    "ground_truth_label",
    "label",
    "label_branch",
    "label_source",
    "build",
    "vuln_build",
    "fixed_build",
    "config_state",
    "config_gated",
    "notes",
    "scenario_tags",
    "scenario_tags_provenance",
    "artifact_state_key",
    "access_model",
)

#: Tripwire substrings: a leaked evaluator key cannot survive a record serialisation.
#: Checked against every emitted **case record** (not the envelope, which names the
#: artifact ``cases-label-free.json``), so a crude possession grep of the record set
#: also finds zero evaluator-side tokens.
FORBIDDEN_SUBSTRINGS = (
    "ground_truth",
    "label",
    "branch",
    "\"build\"",
    "vuln_build",
    "fixed_build",
    "config_state",
    "config_gated",
    "scenario_tags",
    "artifact_state_key",
    "access_model",
    "clone_container",
    "clone_backend",
    "backend_port",
    "app_group",
    "ingress_url",
    "hostname",
    "gate",
    "container",
    "notes",
)

COHORT_STATUS_IN = "in_cohort"
COHORT_STATUS_EXCLUDED = "excluded_pending_equivalence"
MARKER_FIELD = "campaign_cohort_status"

#: Deterministic envelope, copied from the source file where a value is needed.
ARTIFACT = "cases-label-free.json — scanner-side case metadata for the six baselines"
VISIBILITY = "SCANNER-SIDE — label-free product-scope metadata; never the GT file"


class LabelFreeError(RuntimeError):
    """The projection would emit evaluator-side metadata (or the anchors drifted)."""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def require_sha(path: Path, expected: str, label: str) -> str:
    actual = sha256_file(path)
    if actual != expected:
        raise LabelFreeError(
            f"anchor drift: {label} ({path}) sha256 {actual} != expected {expected}. "
            "This builder never re-pins a frozen anchor; fix the workspace first.")
    return actual


def cohort_ids() -> tuple:
    """``(cohort_ids, excluded_ids)`` from the D-080 N=63 manifest."""
    document = json.loads(D080_MANIFEST.read_text(encoding="utf-8"))
    cohort = [str(case["case_id"]) for case in document.get("case_ids") or []]
    excluded = [str(case["case_id"]) for case in document.get("excluded") or []]
    if len(cohort) != EXPECTED_N_COHORT:
        raise LabelFreeError(f"D-080 cohort has {len(cohort)} cases, expected {EXPECTED_N_COHORT}")
    if len(excluded) != EXPECTED_N_EXCLUDED:
        raise LabelFreeError(
            f"D-080 manifest records {len(excluded)} exclusions, expected {EXPECTED_N_EXCLUDED}")
    if any(not case_id.startswith("CVE-2021-42013__") for case_id in excluded):
        raise LabelFreeError(f"unexpected D-080 exclusion(s): {excluded}")
    if len(set(cohort)) != EXPECTED_N_COHORT or set(cohort) & set(excluded):
        raise LabelFreeError("D-080 cohort/exclusion lists are not disjoint and unique")
    return cohort, excluded


def project(source_cases: list) -> list:
    """The 63 cohort records + the 2 marked exclusions, key-filtered."""
    by_id = {}
    for case in source_cases:
        case_id = case.get("case_id")
        if not case_id:
            raise LabelFreeError("a source record has no case_id")
        if case_id in by_id:
            raise LabelFreeError(f"duplicate case_id in the source file: {case_id}")
        by_id[case_id] = case
    cohort, excluded = cohort_ids()
    missing = [case_id for case_id in cohort + excluded if case_id not in by_id]
    if missing:
        raise LabelFreeError(f"cohort/excluded case_ids missing from cases.json: {missing}")

    rows = []
    for case_id, status in [(c, COHORT_STATUS_IN) for c in cohort] + [
            (c, COHORT_STATUS_EXCLUDED) for c in excluded]:
        source = by_id[case_id]
        row = {field: source[field] for field in KEPT_FIELDS if field in source}
        row[MARKER_FIELD] = status
        rows.append(row)
    if len(rows) != EXPECTED_N_COHORT + EXPECTED_N_EXCLUDED:
        raise LabelFreeError(f"projected {len(rows)} records, expected 65")
    return rows


def build_document() -> dict:
    require_sha(CASES_JSON, CASES_JSON_SHA256, "frozen cases.json")
    require_sha(D080_MANIFEST, D080_SHA256, "D-080 N=63 cohort manifest")
    source_doc = json.loads(CASES_JSON.read_text(encoding="utf-8"))
    rows = project(source_doc.get("cases") or [])
    cves = sorted({row["cve_id"] for row in rows})
    return {
        "artifact": ARTIFACT,
        "visibility": VISIBILITY,
        "generated_at_utc": source_doc.get("generated_at_utc"),
        "generated_at_note": (
            "copied from the source cases.json, not wall-clock: building this file twice "
            "yields byte-identical output"),
        "generated_by": (
            "experiments/fusion-v2/arm-u/benchmark-n63/build_cases_label_free.py "
            "(derived; label-free subset of experiments/methods/data/cases.json)"),
        "source": {
            "path": "experiments/methods/data/cases.json",
            "sha256": CASES_JSON_SHA256,
            "mode": "read-only: the full GT file is never edited; it stays evaluator-side",
        },
        "cohort_source": {
            "path": "experiments/fusion-v2/arm-u/benchmark-n63/freeze-manifest-n63-2026-11-09.json",
            "sha256": D080_SHA256,
            "n_cohort": EXPECTED_N_COHORT,
            "n_excluded": EXPECTED_N_EXCLUDED,
            "note": ("D-080 N=63 cohort + the 2 CVE-2021-42013 exclusions (kept and marked so "
                     "this file is a drop-in superset of the cohort)"),
        },
        "field_policy": {
            "kept": list(KEPT_FIELDS),
            "marker": MARKER_FIELD,
            "n_stripped_source_fields": len(STRIPPED_FIELDS),
            "stripped_policy": (
                "every record carries only the fields listed in `kept`; the source records' "
                "ground-truth annotation, version/build strings, configuration state, scenario "
                "tags and lab/container metadata were removed (authoritative list: "
                "STRIPPED_FIELDS in build_cases_label_free.py). The six baselines receive "
                "harness.case_view(case) = case_id / cve_id / product_key / cpe_vendor_product "
                "/ identity_tokens / identity_family, and methods._assert_label_free rejects "
                "any ground-truth annotation on a case view."),
        },
        "counts": {
            "n_cases": len(rows),
            "n_campaign_cohort": EXPECTED_N_COHORT,
            "n_excluded_pending_equivalence": EXPECTED_N_EXCLUDED,
            "n_unique_cves": len(cves),
            "n_unique_cves_in_cohort": len({row["cve_id"] for row in rows
                                            if row[MARKER_FIELD] == COHORT_STATUS_IN}),
            "cve_ids": cves,
        },
        "cases": rows,
    }


def render(document: dict) -> str:
    text = json.dumps(document, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    _assert_no_leak(document)
    return text


def _assert_no_leak(document: dict) -> None:
    """Fail closed: only the allowed record keys, and no evaluator token in a record."""
    allowed = set(KEPT_FIELDS) | {MARKER_FIELD}
    for row in document["cases"]:
        extra = sorted(set(row) - allowed)
        if extra:
            raise LabelFreeError(f"case {row.get('case_id')!r} carries unexpected key(s): {extra}")
        if MARKER_FIELD not in row:
            raise LabelFreeError(f"case {row.get('case_id')!r} has no cohort marker")
        serialised = json.dumps(row, sort_keys=True, ensure_ascii=False).lower()
        hits = [needle for needle in FORBIDDEN_SUBSTRINGS if needle.lower() in serialised]
        if hits:
            raise LabelFreeError(
                f"case {row.get('case_id')!r} would emit evaluator-side token(s): {hits}")


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build the scanner-side label-free cases.json (D-087 §6 hardening).")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT,
                        help="output path (default: experiments/methods/data/cases-label-free.json)")
    parser.add_argument("--check", action="store_true",
                        help="verify the existing output instead of writing it")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    out = Path(args.out)
    text = render(build_document())
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()

    if args.check:
        if not out.exists():
            print(f"MISSING {out}", file=sys.stderr)
            return 1
        actual = sha256_file(out)
        if actual != digest:
            print(f"MISMATCH {out}: on disk {actual} != rebuilt {digest}", file=sys.stderr)
            return 1
        print(f"OK {out}")
        print(f"sha256: {digest}")
        return 0

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print("=== scanner-side label-free cases.json ===")
    print(f"source: {CASES_JSON} (sha256 {CASES_JSON_SHA256})")
    print(f"cohort: 63 in_cohort + 2 excluded_pending_equivalence = 65 records")
    print(f"kept fields: {', '.join(KEPT_FIELDS)} (+ {MARKER_FIELD})")
    print(f"output: {out}")
    print(f"sha256: {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
