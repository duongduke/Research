#!/usr/bin/env python3
"""rescore_d095b_d101_runstatus.py — OFFLINE what-if of the D-101 §1 run_status rule.

Read-only over the frozen d095b profile outputs.  No lab, no SSH, no API call,
no benchmark run, no file in the campaign is modified; the only write is the
``--out`` JSON.

What is being re-scored
-----------------------
The d095b scorer (``n63-final-d095b-2026-11-17/scorer/score_v2_profiles.py``)
scores any run that ended ``execution-error``/``error``/``partial`` as ``Unknown``
(``NEGATIVE_RUN_STATUS``).  D-101 §1 changes the *runner* so a decisive verdict
(``prediction != "Unknown"``) stays ``completed`` even when a parallel branch
failed.  The what-if here applies the **result** of that rule directly to the
already-recorded raw predictions:

    scored = raw_prediction            if raw_prediction != "Unknown"
    scored = "Unknown"                 otherwise

i.e. a decisive raw verdict is trusted regardless of the recorded ``run_status``.
The raw ``prediction`` and ``run_status`` fields are copied verbatim from
``results/<token>.json``; ground truth comes from the evaluator-side
``fusion-v2-live/cases-n63.tsv`` (``gt`` column) and is cross-checked against
``experiments/methods/data/cases.json`` (the file the pinned scorer uses).

Scope: this is a what-if of the **run_status fix only**.  It says nothing about
the D-101 §2 nuclei ``max_tokens``/D-100 budget changes, which need a new lab run.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent                       # reviews/artifacts
REPO = HERE.parents[1]
FUSION = REPO / "experiments" / "fusion-v2"
METHODS = REPO / "experiments" / "methods"
sys.path.insert(0, str(METHODS))

import metrics as metrics_mod  # noqa: E402

CAMPAIGN = FUSION / "arm-u" / "benchmark-n63"
D095B = CAMPAIGN / "n63-final-d095b-2026-11-17"
PHASE2 = D095B / "phase2-v2"
CASES_TSV = CAMPAIGN / "fusion-v2-live" / "cases-n63.tsv"
CASES_JSON = METHODS / "data" / "cases.json"
PROFILES = ("v2-on", "v2-on-nogen")

#: the pinned scorer's rule
NEGATIVE_RUN_STATUS = ("execution-error", "error", "partial")


def sha256(path: Path) -> str:
    import hashlib
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_gt() -> dict:
    """token -> {case_id, cve_id, gt} from the campaign table (evaluator side)."""
    out = {}
    with CASES_TSV.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            out[row["token"]] = {
                "case_id": row["case_id"],
                "cve_id": row["cve_id"],
                "ground_truth_label": row["gt"],
            }
    return out


def load_cases_json_labels() -> dict:
    doc = json.loads(CASES_JSON.read_text(encoding="utf-8"))
    return {case["case_id"]: case.get("ground_truth_label") for case in doc["cases"]}


def load_results(profile_dir: Path) -> dict:
    out = {}
    for path in sorted((profile_dir / "results").glob("*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        out[doc["token"]] = doc
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)

    gt = load_gt()
    json_labels = load_cases_json_labels()
    label_mismatches = [
        {"token": token, "case_id": row["case_id"], "tsv_gt": row["ground_truth_label"],
         "cases_json_label": json_labels.get(row["case_id"])}
        for token, row in gt.items()
        if json_labels.get(row["case_id"]) != row["ground_truth_label"]
    ]

    cases = [{"case_id": row["case_id"], "cve_id": row["cve_id"],
              "ground_truth_label": row["ground_truth_label"]}
             for _, row in sorted(gt.items())]
    n_applicable = sum(1 for c in cases if c["ground_truth_label"] == "Applicable")
    n_na = sum(1 for c in cases if c["ground_truth_label"] == "Not Applicable")

    payload = {
        "artifact": "d095b offline re-score — D-101 §1 run_status what-if",
        "date": "2026-11-19",
        "not_a_re_measure": (
            "applies the D-101 §1 run_status rule (decisive raw verdict trusted even when "
            "run_status was error/partial) to the ALREADY RECORDED d095b raw predictions; "
            "it does not re-run the benchmark, the lab, or any budget change (D-100/D-101 §2)"
        ),
        "sources": {
            "campaign": str(D095B.relative_to(REPO)),
            "profiles": list(PROFILES),
            "results_glob": "phase2-v2/<profile>/results/*.json",
            "ground_truth": {
                "path": str(CASES_TSV.relative_to(REPO)),
                "sha256": sha256(CASES_TSV),
                "column": "gt",
            },
            "ground_truth_cross_check": {
                "path": str(CASES_JSON.relative_to(REPO)),
                "sha256": sha256(CASES_JSON),
                "mismatches_vs_tsv": label_mismatches,
            },
            "pinned_scorer": {
                "path": str((D095B / "scorer" / "score_v2_profiles.py").relative_to(REPO)),
                "sha256": sha256(D095B / "scorer" / "score_v2_profiles.py"),
                "old_rule": "scored = Unknown if run_status in %s or no result" % (NEGATIVE_RUN_STATUS,),
            },
            "recorded_metrics": {
                profile: {
                    "path": str((PHASE2 / f"metrics-{profile}.json").relative_to(REPO)),
                    "sha256": sha256(PHASE2 / f"metrics-{profile}.json"),
                }
                for profile in PROFILES
            },
        },
        "labels": {
            "n_cases": len(cases),
            "n_applicable": n_applicable,
            "n_not_applicable": n_na,
        },
        "rule": {
            "new": "scored = raw_prediction if raw_prediction != 'Unknown' else 'Unknown'",
            "old": "scored = 'Unknown' if run_status in NEGATIVE_RUN_STATUS else raw_prediction",
            "recall_denominator": n_applicable,
        },
        "profiles": {},
    }

    for profile in PROFILES:
        profile_dir = PHASE2 / profile
        results = load_results(profile_dir)
        tokens = sorted(gt)
        missing = [t for t in tokens if t not in results]
        extra = sorted(set(results) - set(tokens))

        old_preds, new_preds, records, changed = {}, {}, [], []
        for token in tokens:
            case = gt[token]
            row = results.get(token)
            raw = row.get("prediction") if row else None
            run_status = (row.get("run_status") if row else None) or "not-measured"
            old = "Unknown" if (run_status in NEGATIVE_RUN_STATUS or raw is None) else raw
            new = raw if (raw is not None and raw != "Unknown") else "Unknown"
            old_preds[case["case_id"]] = old
            new_preds[case["case_id"]] = new
            records.append({
                "token": token,
                "case_id": case["case_id"],
                "cve_id": case["cve_id"],
                "hostname": (row or {}).get("hostname"),
                "ground_truth_label": case["ground_truth_label"],
                "raw_prediction": raw,
                "run_status": run_status,
                "scored_prediction_old": old,
                "scored_prediction_new": new,
                "changed": old != new,
            })
            if old != new:
                changed.append(records[-1])

        old_metrics = metrics_mod.evaluate({profile: old_preds}, cases)["methods"][profile]
        new_metrics = metrics_mod.evaluate({profile: new_preds}, cases)["methods"][profile]

        payload["profiles"][profile] = {
            "results_dir": str(profile_dir.relative_to(REPO)),
            "n_results_files": len(results),
            "missing_results": missing,
            "extra_results": extra,
            "old_rule": {"confusion": old_metrics["confusion"], "scores": old_metrics["scores"]},
            "new_rule_d101": {"confusion": new_metrics["confusion"], "scores": new_metrics["scores"]},
            "delta": {
                key: new_metrics["confusion"][key] - old_metrics["confusion"][key]
                for key in ("TP", "FP", "TN", "FN_def", "U_A", "U_N")
            },
            "changed_cases": changed,
            "cases": records,
        }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=1, ensure_ascii=False, sort_keys=False) + "\n",
                        encoding="utf-8")
    print(json.dumps({p: {"old": payload["profiles"][p]["old_rule"]["confusion"],
                          "new": payload["profiles"][p]["new_rule_d101"]["confusion"],
                          "n_changed": len(payload["profiles"][p]["changed_cases"])}
                      for p in PROFILES}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
