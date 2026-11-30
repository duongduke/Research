#!/usr/bin/env python3
"""Generate ``config/benchmark-eligibility.json`` for the Fusion v2 benchmark.

Deterministic, offline, read-only on its inputs.  Source of truth:

* ``experiments/methods/data/cases.json`` — the 70-case cohort + GT labels.
* **D-068** (ACCEPTED, 2026-11-03) — exclude the 4 Roundcube ``config_on``
  cases whose historical GT was established on a *simulated* impact config that
  the bounded recipe B v2 cannot re-establish ("pending equivalence").
* **D-024** — ``CVE-2019-6341__unresolved`` is ``Unresolved`` and therefore
  outside the metric denominator.

Eligibility criterion (D-068), applied to the whole cohort: a case is eligible
iff its GT deployment/state can be reproduced and re-verified for the live run.
The 4 excluded ``config_on`` rows do not meet it this round; ``config_off`` rows
of the same CVEs stay eligible.

The output is consumed by ``score_benchmark.py --final`` (N=65).  Re-running
this script on the same ``cases.json`` produces byte-identical output.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

FUSION_ROOT = Path(__file__).resolve().parent
REPO = FUSION_ROOT.parents[1]
CASES_PATH = REPO / "experiments" / "methods" / "data" / "cases.json"
OUT_PATH = FUSION_ROOT / "config" / "benchmark-eligibility.json"

#: D-068: excluded because their historical GT rests on a simulated impact
#: config (planted traversal plugin / planted file) that the bounded recipe B v2
#: does not reproduce.  Never inferred from labels — this is the explicit list.
CONFIG_ON_EXCLUDED = (
    "CVE-2020-12640__config_on_vuln",
    "CVE-2020-12640__config_on_fixed",
    "CVE-2020-12641__config_on_vuln",
    "CVE-2020-12641__config_on_fixed",
)

CONFIG_ON_REASON = (
    "excluded by D-068: historical GT used a simulated impact config "
    "(planted traversal plugin / planted file); not reproduced by the bounded "
    "recipe B v2 (pending equivalence)"
)
UNRESOLVED_REASON = "Unresolved GT — outside the metric denominator (D-024/D-068)"

SCORED_LABELS = ("Applicable", "Not Applicable")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build() -> dict:
    payload = json.loads(CASES_PATH.read_text(encoding="utf-8"))
    cases = payload["cases"]
    by_id = {case["case_id"]: case for case in cases}
    if len(by_id) != len(cases):
        raise SystemExit("duplicate case_id in cases.json")

    missing = [case_id for case_id in CONFIG_ON_EXCLUDED if case_id not in by_id]
    if missing:
        raise SystemExit(f"D-068 excluded case(s) not found in cases.json: {missing}")

    excluded_ids = set(CONFIG_ON_EXCLUDED)
    excluded = []
    for case_id in CONFIG_ON_EXCLUDED:
        case = by_id[case_id]
        excluded.append(
            {
                "case_id": case_id,
                "cve_id": case["cve_id"],
                "ground_truth_label": case["ground_truth_label"],
                "label_branch": case.get("label_branch") or None,
                "config_state": case.get("config_state"),
                "reason": CONFIG_ON_REASON,
            }
        )
    unresolved = [case for case in cases if case["ground_truth_label"] == "Unresolved"]
    for case in sorted(unresolved, key=lambda item: item["case_id"]):
        excluded_ids.add(case["case_id"])
        excluded.append(
            {
                "case_id": case["case_id"],
                "cve_id": case["cve_id"],
                "ground_truth_label": case["ground_truth_label"],
                "label_branch": case.get("label_branch") or None,
                "config_state": case.get("config_state"),
                "reason": UNRESOLVED_REASON,
            }
        )

    scored = sorted(
        case["case_id"]
        for case in cases
        if case["case_id"] not in excluded_ids
        and case["ground_truth_label"] in SCORED_LABELS
    )
    scored_set = set(scored)
    if len(scored_set) != len(scored):
        raise SystemExit("duplicate scored case_id")

    branch = Counter(
        (by_id[case_id].get("label_branch") or "none") for case_id in scored
    )
    label_dist = Counter(by_id[case_id]["ground_truth_label"] for case_id in scored)

    doc = {
        "revision": "2026-11-03 (D-068)",
        "artifact": "Fusion v2 benchmark eligibility manifest — scored cohort for --final",
        "generated_by": "experiments/fusion-v2/build_eligibility.py",
        "generated_at_utc": "2026-11-03T00:36:00Z",
        "sources": {
            "cases": {
                "path": "experiments/methods/data/cases.json",
                "sha256": _sha256(CASES_PATH),
                "n_cases": len(cases),
            },
            "decision": "D-068 (ACCEPTED, 2026-11-03)",
            "related": ["D-024 (Unresolved outside denominator)"],
        },
        "eligibility_criterion": (
            "D-068: a case is eligible iff its GT deployment/state can be reproduced "
            "and re-verified for the live run; the 4 Roundcube config_on cases used a "
            "simulated impact config that cannot be re-established this round. "
            "CVE-2019-6341 is eligible to run but Unresolved, so it is not scored."
        ),
        "n_total_cases": len(cases),
        "n_scored": len(scored),
        "n_excluded": len(excluded),
        "scored_case_ids": scored,
        "scored_label_distribution": {
            "Applicable": label_dist.get("Applicable", 0),
            "Not Applicable": label_dist.get("Not Applicable", 0),
            "label_branch_a": branch.get("a", 0),
            "label_branch_b": branch.get("b", 0),
        },
        "excluded": excluded,
    }

    if len(cases) != 70 or len(scored) != 65 or len(excluded) != 5:
        raise SystemExit(
            f"unexpected cohort shape: total={len(cases)} scored={len(scored)} "
            f"excluded={len(excluded)} (expected 70 / 65 / 5 per D-068)"
        )
    if doc["scored_label_distribution"] != {
        "Applicable": 30,
        "Not Applicable": 35,
        "label_branch_a": 29,
        "label_branch_b": 6,
    }:
        raise SystemExit(
            f"unexpected scored GT distribution: {doc['scored_label_distribution']}"
        )
    return doc


def main() -> int:
    doc = build()
    OUT_PATH.write_text(
        json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"wrote {OUT_PATH.relative_to(REPO)}: "
        f"n_total={doc['n_total_cases']} n_scored={doc['n_scored']} "
        f"n_excluded={doc['n_excluded']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
