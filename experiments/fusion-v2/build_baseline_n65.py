"""build_baseline_n65.py — filter the six v1 baseline vectors to the D-068 cohort (N=65).

Evaluator-side, offline, deterministic. It does **not** re-run any method: it
reads the frozen V13 predictions (``experiments/methods/output/benchmark-v13/
predictions.json``), drops the 4 Roundcube ``config_on`` cases excluded by D-068,
keeps every remaining verdict byte-identical, and recomputes the metrics with the
frozen ``experiments/methods/metrics.py`` (D-026). V12/V13 are never written.

Output (new artifact)::

    experiments/fusion-v2/baseline/baseline-v1-n65/
        predictions.json   # {"methods": {method: {case_id: prediction}}}
        metrics.json       # metrics.evaluate(...) output, N=65
        manifest.json      # source + output sha256, exclusion, method set

Usage::

    python3 build_baseline_n65.py
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

FUSION_ROOT = Path(__file__).resolve().parent
REPO = FUSION_ROOT.parents[1]
METHODS_DIR = REPO / "experiments" / "methods"
for _p in (REPO, FUSION_ROOT, METHODS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import metrics  # noqa: E402  (experiments/methods/metrics.py)

V13_PREDICTIONS = METHODS_DIR / "output" / "benchmark-v13" / "predictions.json"
V13_METRICS = METHODS_DIR / "output" / "benchmark-v13" / "metrics.json"
CASES = METHODS_DIR / "data" / "cases.json"
ELIGIBILITY = FUSION_ROOT / "config" / "benchmark-eligibility.json"
OUT_DIR = FUSION_ROOT / "baseline" / "baseline-v1-n65"

# The four cases excluded from the cohort by D-068 (pending equivalence).
D068_EXCLUDED = {
    "CVE-2020-12640__config_on_vuln",
    "CVE-2020-12640__config_on_fixed",
    "CVE-2020-12641__config_on_vuln",
    "CVE-2020-12641__config_on_fixed",
}


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    cases_doc = load_json(CASES)
    cases = cases_doc["cases"]
    eligibility = load_json(ELIGIBILITY)
    v13_preds = load_json(V13_PREDICTIONS)

    # 1. Cross-check the eligibility manifest exclusion set against D-068.
    elig_excluded = {e["case_id"] for e in eligibility["excluded"]}
    unresolved_ids = {
        c["case_id"] for c in cases if c.get("ground_truth_label") == "Unresolved"
    }
    assert elig_excluded - unresolved_ids == D068_EXCLUDED, (
        "eligibility excluded != D-068 set (minus unresolved): "
        f"{elig_excluded - unresolved_ids - D068_EXCLUDED}"
    )
    assert elig_excluded & unresolved_ids == {c["case_id"] for c in cases if c.get("ground_truth_label") == "Unresolved"}

    # 2. Metric case list = all cases minus the 4 config_on (Unresolved 6341 is
    #    kept here and excluded from N by metrics.evaluate itself).
    metric_cases = [c for c in cases if c["case_id"] not in D068_EXCLUDED]
    assert len(metric_cases) == 66, f"expected 66 metric cases, got {len(metric_cases)}"
    scored_ids = {c["case_id"] for c in metric_cases if c.get("ground_truth_label") != "Unresolved"}
    assert len(scored_ids) == 65, f"expected 65 scored cases, got {len(scored_ids)}"

    # 3. Per-method prediction vectors from V13 (verdicts kept unchanged).
    per_method: dict[str, dict[str, str]] = {}
    for rec in v13_preds["per_case_records"]:
        cid = rec["case_id"]
        if cid in D068_EXCLUDED:
            continue
        per_method.setdefault(rec["method"], {})[cid] = rec["prediction"]

    # Sanity: 6 methods, each 66 cases, every prediction in the allowed set.
    for method, preds in per_method.items():
        assert len(preds) == 66, f"{method}: {len(preds)} cases (expected 66)"
        for cid, p in preds.items():
            assert p in ("Applicable", "Not Applicable", "Unknown"), (method, cid, p)
    assert set(per_method) == {
        "cpe_only", "advisory_only", "patch_only",
        "advisory_observed", "fusion", "nuclei_only",
    }, f"method set {sorted(per_method)}"

    # 4. Recompute metrics with the frozen metrics module (D-026).
    result = metrics.evaluate(per_method, metric_cases)
    assert result["n_cases"] == 66
    for method, block in result["methods"].items():
        assert block["scores"]["N"] == 65, f"{method}: N={block['scores']['N']}"

    # 5. Write the new artifact (never touches V12/V13).
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    predictions_out = {
        "unit": "case",
        "description": "Filtered v1 baseline predictions for the D-068 cohort (N=65). Verdicts are byte-identical to benchmark-v13; only the 4 Roundcube config_on cases are dropped.",
        "source": {
            "predictions": {
                "path": str(V13_PREDICTIONS.relative_to(REPO)),
                "sha256": sha256_file(V13_PREDICTIONS),
            },
            "cases": {"path": str(CASES.relative_to(REPO)), "sha256": sha256_file(CASES)},
            "eligibility": {"path": str(ELIGIBILITY.relative_to(REPO)), "sha256": sha256_file(ELIGIBILITY)},
            "excluded_by_d068": sorted(D068_EXCLUDED),
        },
        "methods": per_method,
    }
    pred_text = json.dumps(predictions_out, indent=1, sort_keys=True)
    (OUT_DIR / "predictions.json").write_text(pred_text + "\n", encoding="utf-8")

    metric_text = json.dumps(result, indent=1, sort_keys=True)
    (OUT_DIR / "metrics.json").write_text(metric_text + "\n", encoding="utf-8")

    manifest = {
        "artifact": "filtered v1 baseline for the Fusion v2 benchmark (D-068, N=65)",
        "generated_by": "experiments/fusion-v2/build_baseline_n65.py",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "methods": sorted(per_method),
        "n_metric_cases": 66,
        "n_scored": 65,
        "excluded_by_d068": sorted(D068_EXCLUDED),
        "sources": {
            "cases": {"path": str(CASES.relative_to(REPO)), "sha256": sha256_file(CASES)},
            "v13_predictions": {"path": str(V13_PREDICTIONS.relative_to(REPO)), "sha256": sha256_file(V13_PREDICTIONS)},
            "v13_metrics_untouched": {"path": str(V13_METRICS.relative_to(REPO)), "sha256": sha256_file(V13_METRICS)},
            "eligibility": {"path": str(ELIGIBILITY.relative_to(REPO)), "sha256": sha256_file(ELIGIBILITY)},
            "metrics_module": {"path": "experiments/methods/metrics.py", "sha256": sha256_file(METHODS_DIR / "metrics.py")},
        },
        "outputs": {
            "predictions.json": {"path": str((OUT_DIR / "predictions.json").relative_to(REPO)), "sha256": sha256_text(pred_text + "\n")},
            "metrics.json": {"path": str((OUT_DIR / "metrics.json").relative_to(REPO)), "sha256": sha256_text(metric_text + "\n")},
        },
    }
    (OUT_DIR / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8")

    # 6. Summarize to stdout.
    print("=== Filtered v1 baseline (N=65) ===")
    for method in sorted(per_method):
        b = result["methods"][method]
        s = b["scores"]
        conf = b["confusion"]
        print(f"  {method:16s} TP={conf['TP']:2d} FP={conf['FP']:2d} TN={conf['TN']:2d} "
              f"U_A={conf['U_A']:2d} U_N={conf['U_N']:2d} | prec={s['precision']} rec={s['recall']} F1={s['F1']}")
    print("output:", OUT_DIR)
    print("manifest sha256:", sha256_file(OUT_DIR / "manifest.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
