"""score_benchmark.py — evaluator-side scoring bridge for the Fusion v2 benchmark.

**Evaluator-only.** This module is the *last* step of the pipeline: it reads the
``decisions.json`` a run already stored, maps each opaque ``assessment_id`` back
to the benchmark ``case_id`` through :class:`adapters.benchmark.OpaqueBridge`,
and only then joins the ground truth by calling the frozen metric module
``experiments/methods/metrics.py`` (``evaluate`` — D-026).

It never talks to a network, DeepSeek, a target or a lab, never re-runs an
assessment and never writes into a run directory.  Labels exist on this side
only; a provider/decision never sees them.

What this bridge deliberately does **not** do
---------------------------------------------
* It does not re-implement the metric formulas.  ``metrics.evaluate`` is the
  single source of truth for TP/FP/TN/FN_def/U_A/U_N, precision, recall, F1,
  coverage and the Unknown rate (D-026).  A monkeypatched ``metrics.evaluate``
  changes this module's output, which is what the tests assert.
* It does not fill a missing case with ``Unknown``.  A case with no decision in
  a replicate is *not measured* — reported as ``missing_case`` +
  ``completeness=false`` and excluded from that replicate's metric input.
* It does not vote across replicates and does not pick a "best" replicate.  The
  three independent replicates are scored separately; :func:`consistency`
  reports the agreement level only (unanimous / majority / all different).
* It does not merge calibration or smoke runs.  Which run directories belong to
  the benchmark is declared by the caller's manifest — the module only reads
  the entries it is given.

Run status is kept visible: a decision produced by a run that ended ``partial``
or ``error`` still counts in the metric but with an explicit **scored
prediction** of ``Unknown`` (benchmark plan §10 / D-067):

* ``raw_prediction`` — ``decision["prediction"]`` exactly as recorded;
* ``scored_prediction`` — ``"Unknown"`` when ``run_status`` is ``error`` or
  ``partial``, otherwise ``raw_prediction``.

``score()`` always receives ``scored_prediction`` values, so an infrastructure
failure is an honest abstention rather than a lucky/unlucky verdict.  Both
values stay on every record and the raw→scored overrides are listed separately
by :func:`attribution`, so nothing is hidden.

``--final`` (or ``build_report(..., final=True)``) adds the pre-registered
freeze check: exactly three replicates ``[1, 2, 3]``, each one a single run
directory, each covering **every scored case** declared by
``config/benchmark-eligibility.json`` (N=65 = 70 cases − 4 Roundcube
``config_on`` excluded by D-068 − 1 ``Unresolved`` case).  A missing/extra
replicate or a missing/unscorable scored case **blocks** the report (exit code
!= 0).  The 5 excluded cases may be absent; they are never required and are
also excluded from the metric input, so ``N`` stays 65.  Final mode never fills
a missing case with ``Unknown``; the normal mode keeps the old
"not measured, ``completeness=false``, rc 0" behaviour.

CLI::

    python3 score_benchmark.py --manifest runs/manifest.json \
        --out results/benchmark-v2/scoring.json [--final]

The manifest is ``{"runs": [{"replicate": 1, "dir": "runs/<run_id>"}, ...]}``.
In normal mode the exit code is non-zero only for structural validation errors
(``invalid_id`` / ``duplicate_case_replicate`` / ``missing_prediction``);
``missing_case`` means "not measured yet" and is reported without failing.  In
final mode both classes block.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

FUSION_ROOT = Path(__file__).resolve().parent
REPO = FUSION_ROOT.parents[1]
METHODS_DIR = REPO / "experiments" / "methods"
for _path in (REPO, FUSION_ROOT, METHODS_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

#: The frozen metric module (D-026).  Imported as a module on purpose: the
#: bridge must call ``metrics.evaluate`` so the tests can prove the call.
import metrics  # noqa: E402

from adapters.benchmark import OpaqueBridge  # noqa: E402

__all__ = [
    "DEFAULT_CASES",
    "ELIGIBILITY_MANIFEST",
    "METHOD",
    "PREDICTIONS",
    "RUN_STATUSES",
    "FORCED_UNKNOWN_RUN_STATUSES",
    "FINAL_REPLICATES",
    "load_cases",
    "load_eligibility",
    "read_run",
    "collect",
    "score",
    "group_by_case",
    "attribution",
    "consistency",
    "validate_final",
    "build_report",
    "main",
]

DEFAULT_CASES = METHODS_DIR / "data" / "cases.json"

#: D-068 scored-cohort manifest (N=65).  ``--final`` reads its
#: ``scored_case_ids`` instead of deriving the denominator from label presence.
ELIGIBILITY_MANIFEST = FUSION_ROOT / "config" / "benchmark-eligibility.json"

#: Method key reported to ``metrics.evaluate`` — one method, three replicates.
METHOD = "fusion_v2"

#: Prediction / status vocabularies are taken from the metric+decision modules,
#: never redeclared as a second source of truth.
PREDICTIONS = tuple(metrics.PREDICTIONS)
RUN_STATUSES = ("completed", "partial", "error")

#: benchmark plan §10: a decision produced by a failed/partial run is scored as
#: ``Unknown`` (honest abstention), while its as-recorded value stays visible.
FORCED_UNKNOWN_RUN_STATUSES = ("error", "partial")

#: Final mode is pre-registered as exactly three independent replicates.
FINAL_REPLICATES = (1, 2, 3)

#: Structural errors (exit code != 0).  ``missing_case`` is deliberately absent:
#: a case that was not measured is not a malformed decision set.  Final mode
#: promotes it to a blocking error (see :func:`validate_final`).
STRUCTURAL_ERRORS = ("invalid_id", "duplicate_case_replicate", "missing_prediction")


# --------------------------------------------------------------------------- #
# inputs
# --------------------------------------------------------------------------- #
def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_cases(path: Path = DEFAULT_CASES) -> Tuple[List[dict], OpaqueBridge]:
    """Read the benchmark cohort and build the opaque-ID bridge.

    ``cases.json`` is the evaluator-side case metadata (it carries the GT label).
    Only this module may read the labels; the bridge hands the runtime a
    label-free view.  Accepts either ``{"cases": [...]}`` or a bare list.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"case metadata not found: {path}")
    payload = json.loads(path.read_text(encoding="utf-8"))
    cases = payload.get("cases") if isinstance(payload, dict) else payload
    if not isinstance(cases, list) or not cases:
        raise ValueError(f"{path}: expected a non-empty 'cases' list")
    for case in cases:
        if not isinstance(case, dict) or "case_id" not in case or "cve_id" not in case:
            raise ValueError(f"{path}: every case needs case_id and cve_id")
    return cases, OpaqueBridge(cases)


def load_eligibility(path: Path = ELIGIBILITY_MANIFEST) -> dict:
    """Read the D-068 scored-cohort manifest (``config/benchmark-eligibility.json``).

    Returns a flat view::

        {"path": str, "sha256": str, "payload": dict,
         "scored_case_ids": [...], "excluded": [...]}

    The scored ids are validated as a non-empty, duplicate-free list.  This is
    evaluator-side metadata only: it selects which cases count, it never changes
    a case's ground-truth label.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"eligibility manifest not found: {path}")
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"{path}: expected a JSON object")
    scored = payload.get("scored_case_ids")
    if not isinstance(scored, list) or not scored:
        raise ValueError(f"{path}: 'scored_case_ids' must be a non-empty list")
    if any(not isinstance(case_id, str) for case_id in scored):
        raise ValueError(f"{path}: 'scored_case_ids' entries must be strings")
    if len(set(scored)) != len(scored):
        raise ValueError(f"{path}: duplicate case_id in 'scored_case_ids'")
    if payload.get("n_scored") is not None and int(payload["n_scored"]) != len(scored):
        raise ValueError(
            f"{path}: n_scored={payload['n_scored']} does not match "
            f"{len(scored)} scored_case_ids"
        )
    excluded = payload.get("excluded") or []
    if not isinstance(excluded, list):
        raise ValueError(f"{path}: 'excluded' must be a list")
    return {
        "path": str(path),
        "sha256": _sha256_file(path),
        "payload": payload,
        "scored_case_ids": list(scored),
        "excluded": excluded,
    }


def read_run(directory: Path) -> List[dict]:
    """Read ``<dir>/decisions.json`` and return its decision records."""
    directory = Path(directory)
    path = directory / "decisions.json"
    if not path.exists():
        raise FileNotFoundError(
            f"no decisions.json in run directory {directory} — is this a finished run?"
        )
    payload = json.loads(path.read_text(encoding="utf-8"))
    decisions = payload.get("decisions") if isinstance(payload, dict) else None
    if not isinstance(decisions, list):
        raise ValueError(f"{path}: expected a 'decisions' list")
    return decisions


# --------------------------------------------------------------------------- #
# collection + validation
# --------------------------------------------------------------------------- #
def cohort_case_ids(bridge: OpaqueBridge) -> List[str]:
    """Evaluator-side cohort ids known to the bridge."""
    ids = getattr(bridge, "_case_ids", None)
    if ids:
        return sorted(ids)
    return sorted(set(bridge.evaluator_map().values()))


def collect(run_entries: Iterable[dict], bridge: OpaqueBridge) -> dict:
    """Join opaque ids to case ids and validate the decision set.

    ``run_entries`` = ``[{"replicate": int, "dir": str}, ...]``.  Every record is
    stored per ``(replicate, case_id)``; the first record wins and any further
    occurrence of the same pair is reported as a duplicate.

    Validation buckets (all reported, none silently repaired):

    * ``invalid_id`` — ``assessment_id`` does not map to a benchmark case;
    * ``duplicate_case_replicate`` — the same case appears twice in one replicate;
    * ``missing_prediction`` — a decision exists but its ``prediction`` is empty
      or outside :data:`PREDICTIONS` (it is kept visible, marked ``scorable``
      false, and excluded from the metric rather than being rewritten);
    * ``missing_case`` — a cohort case has no decision in that replicate
      ("not measured"; never auto-filled with ``Unknown``).

    Every record keeps both ``raw_prediction`` (as recorded) and
    ``scored_prediction`` (``Unknown`` for an ``error``/``partial`` run, else the
    raw value) plus the boolean ``prediction_overridden``.
    """
    expected = cohort_case_ids(bridge)
    replicates: Dict[int, Dict[str, dict]] = {}
    run_dirs: Dict[int, List[str]] = {}
    invalid_id: List[dict] = []
    missing_prediction: List[dict] = []
    duplicates: Dict[Tuple[int, str], dict] = {}

    for entry in run_entries:
        if "replicate" not in entry or "dir" not in entry:
            raise ValueError(f"manifest entry needs 'replicate' and 'dir': {entry!r}")
        replicate = int(entry["replicate"])
        directory = str(entry["dir"])
        run_dirs.setdefault(replicate, []).append(directory)
        store = replicates.setdefault(replicate, {})
        decisions = read_run(Path(directory))

        for index, decision in enumerate(decisions):
            if not isinstance(decision, dict):
                raise ValueError(f"{directory}: decision #{index} is not an object")
            assessment_id = decision.get("assessment_id")
            case_id = bridge.real_case_id(assessment_id) if isinstance(assessment_id, str) else None
            if case_id is None:
                invalid_id.append(
                    {
                        "replicate": replicate,
                        "run_dir": directory,
                        "decision_index": index,
                        "decision_id": decision.get("decision_id"),
                        "assessment_id": assessment_id,
                        "cve_id": decision.get("cve_id"),
                    }
                )
                continue

            prediction = decision.get("prediction")
            raw_prediction = prediction
            scorable = raw_prediction in PREDICTIONS
            run_status = decision.get("run_status")
            if scorable:
                scored_prediction = (
                    "Unknown" if run_status in FORCED_UNKNOWN_RUN_STATUSES else raw_prediction
                )
            else:
                scored_prediction = None
            record = {
                "case_id": case_id,
                "replicate": replicate,
                # ``prediction`` is kept as the as-recorded value for existing
                # consumers; the scoring path reads ``scored_prediction``.
                "prediction": raw_prediction,
                "raw_prediction": raw_prediction,
                "scored_prediction": scored_prediction,
                "prediction_overridden": bool(
                    scorable and scored_prediction != raw_prediction
                ),
                "run_status": run_status,
                "stop_reason": decision.get("stop_reason"),
                "cve_id": decision.get("cve_id"),
                "B": decision.get("B"),
                "rounds": decision.get("rounds"),
                "decision_id": decision.get("decision_id"),
                "run_dir": directory,
                "scorable": scorable,
            }
            if not scorable:
                missing_prediction.append(
                    {
                        "replicate": replicate,
                        "run_dir": directory,
                        "decision_index": index,
                        "decision_id": decision.get("decision_id"),
                        "case_id": case_id,
                        "cve_id": decision.get("cve_id"),
                        "prediction": prediction,
                    }
                )

            existing = store.get(case_id)
            if existing is None:
                store[case_id] = record
            else:
                key = (replicate, case_id)
                tracker = duplicates.setdefault(
                    key,
                    {
                        "replicate": replicate,
                        "case_id": case_id,
                        "count": 1,
                        "run_dirs": sorted({existing["run_dir"]}),
                        "decision_ids": [existing["decision_id"]],
                    },
                )
                tracker["count"] += 1
                tracker["run_dirs"] = sorted(set(tracker["run_dirs"]) | {directory})
                tracker["decision_ids"].append(decision.get("decision_id"))

    missing_case = [
        {"replicate": replicate, "case_id": case_id}
        for replicate in sorted(replicates)
        for case_id in expected
        if case_id not in replicates[replicate]
    ]

    validation = {
        "invalid_id": invalid_id,
        "duplicate_case_replicate": [duplicates[key] for key in sorted(duplicates)],
        "missing_prediction": missing_prediction,
        "missing_case": missing_case,
        "ok": not (invalid_id or duplicates or missing_prediction),
    }
    return {
        "method": METHOD,
        "expected_case_ids": expected,
        "replicates": replicates,
        "run_dirs": {rep: run_dirs[rep] for rep in sorted(run_dirs)},
        "validation": validation,
    }


def group_by_case(collected: dict) -> Dict[str, Dict[int, dict]]:
    """``{case_id: {replicate: record}}`` — the shape attribution/consistency take."""
    out: Dict[str, Dict[int, dict]] = {}
    for replicate, records in collected["replicates"].items():
        for case_id, record in records.items():
            out.setdefault(case_id, {})[replicate] = record
    return out


# --------------------------------------------------------------------------- #
# scoring (delegates to metrics.evaluate — no local formula)
# --------------------------------------------------------------------------- #
def score(replicate_preds: Dict[str, str], cases: List[dict]) -> dict:
    """Score one replicate through the frozen ``metrics.evaluate``.

    ``replicate_preds`` = ``{case_id: scored_prediction}`` for the cases that
    *were* measured (``scored_prediction`` is already ``Unknown`` for an
    ``error``/``partial`` run — benchmark plan §10).  ``cases`` = the full cohort
    (or the cohort slice under test).  Cases absent from ``replicate_preds`` are
    reported as missing and are **not** passed to the metric — no ``Unknown`` is
    invented.
    """
    predictions = {
        case_id: value
        for case_id, value in replicate_preds.items()
        if value in PREDICTIONS
    }
    present_cases = [case for case in cases if case["case_id"] in predictions]
    block = metrics.evaluate({METHOD: predictions}, present_cases)
    method_block = block["methods"][METHOD]
    expected_ids = [case["case_id"] for case in cases]
    missing_ids = sorted(set(expected_ids) - set(predictions))
    return {
        "method": METHOD,
        "n_present": len(present_cases),
        "n_expected": len(cases),
        "completeness": not missing_ids,
        "missing_case_ids": missing_ids,
        "confusion": method_block["confusion"],
        "scores": method_block["scores"],
        "excluded_unresolved": method_block["excluded_unresolved"],
        "case_ids": method_block["case_ids"],
        # kept verbatim for provenance: the whole evaluate() block
        "metrics_block": block,
    }


# --------------------------------------------------------------------------- #
# attribution + consistency (reporting only — no vote, no selection)
# --------------------------------------------------------------------------- #
def _status_counts(records: Iterable[dict]) -> Dict[str, int]:
    counts = Counter(record.get("run_status") for record in records)
    out = {status: counts.get(status, 0) for status in RUN_STATUSES}
    for status, value in sorted(counts.items(), key=lambda item: str(item[0])):
        if status not in out:
            out[str(status)] = value
    return out


def attribution(per_case_runs: Dict[str, Dict[int, dict]]) -> dict:
    """Count decisions by ``run_status`` and by ``stop_reason``.

    ``per_case_runs`` = :func:`group_by_case` output.  Counts are per *decision*
    (case x replicate), and each ``(run_status, stop_reason)`` pair keeps the
    case ids it came from, so an errored run is visible instead of being folded
    into the aggregate score.

    ``prediction_overrides`` lists every decision whose ``scored_prediction``
    differs from its ``raw_prediction`` (an ``error``/``partial`` run scored as
    ``Unknown``).  Raw and scored values are therefore both traceable.
    """
    by_run_status: Counter = Counter()
    by_stop_reason: Counter = Counter()
    pairs: Dict[Tuple[str, str], List[str]] = {}
    by_replicate: Dict[int, Dict[str, Counter]] = {}
    n_decisions = 0
    prediction_overrides: List[dict] = []
    transition_counts: Counter = Counter()

    for case_id in sorted(per_case_runs):
        for replicate in sorted(per_case_runs[case_id]):
            record = per_case_runs[case_id][replicate]
            status = record.get("run_status") or "unknown"
            stop_reason = record.get("stop_reason") or "unknown"
            n_decisions += 1
            by_run_status[status] += 1
            by_stop_reason[stop_reason] += 1
            pairs.setdefault((status, stop_reason), []).append(case_id)
            rep_counts = by_replicate.setdefault(replicate, {"by_run_status": Counter(), "by_stop_reason": Counter()})
            rep_counts["by_run_status"][status] += 1
            rep_counts["by_stop_reason"][stop_reason] += 1

            raw = record.get("raw_prediction", record.get("prediction"))
            scored = record.get("scored_prediction", record.get("prediction"))
            if scored != raw:
                transition_counts[f"{raw}->{scored}"] += 1
                prediction_overrides.append(
                    {
                        "case_id": case_id,
                        "replicate": replicate,
                        "raw_prediction": raw,
                        "scored_prediction": scored,
                        "run_status": status,
                        "stop_reason": stop_reason,
                    }
                )

    status_totals = _status_counts(
        record for case_id in per_case_runs for record in per_case_runs[case_id].values()
    )
    status_stop = [
        {
            "run_status": status,
            "stop_reason": stop_reason,
            "n": len(case_ids),
            "case_ids": sorted(case_ids),
        }
        for (status, stop_reason), case_ids in sorted(
            pairs.items(), key=lambda item: (-len(item[1]), item[0][0], item[0][1])
        )
    ]
    return {
        "n_decisions": n_decisions,
        "n_cases": len(per_case_runs),
        "by_run_status": status_totals,
        "by_stop_reason": dict(sorted(by_stop_reason.items())),
        "by_status_and_stop_reason": status_stop,
        "n_prediction_overrides": len(prediction_overrides),
        "prediction_overrides": prediction_overrides,
        "prediction_transitions": dict(sorted(transition_counts.items())),
        "by_replicate": {
            replicate: {
                "n_decisions": sum(counts["by_run_status"].values()),
                "by_run_status": _status_counts(
                    record
                    for case_id in per_case_runs
                    for rep, record in per_case_runs[case_id].items()
                    if rep == replicate
                ),
                "by_stop_reason": dict(sorted(counts["by_stop_reason"].items())),
            }
            for replicate, counts in sorted(by_replicate.items())
        },
    }


def _scored_prediction(record: dict):
    """Scored value, falling back to the raw one for hand-built records."""
    return record.get("scored_prediction", record.get("prediction"))


def _agreement(predictions: List[str]) -> Tuple[str, str]:
    """Agreement label for one case: unanimous / majority / all different.

    With the intended three replicates the labels are ``3/3``, ``2/3`` and
    ``0/3``; the rule generalises to ``n/n``, ``best/n`` and ``0/n``.
    """
    n = len(predictions)
    if n == 0:
        return "0/0", "no_replicates"
    counts = Counter(predictions)
    best = max(counts.values())
    if best == n:
        return f"{n}/{n}", "unanimous"
    if best == 1 and n > 1:
        return f"0/{n}", "all_different"
    return f"{best}/{n}", "majority"


def consistency(per_case_runs: Dict[str, Dict[int, dict]],
                expected_replicates: Optional[Iterable[int]] = None) -> dict:
    """Report replicate agreement per case — never collapse it into one verdict.

    Each case lists its ``(prediction, run_status)`` per replicate.  A case that
    is absent in a replicate keeps ``n_replicates`` < expected and is flagged
    ``incomplete``; the absent replicate is not filled with ``Unknown``.
    ``expected_replicates`` defaults to the replicates actually observed.

    Agreement uses the **scored** prediction (``Unknown`` for an
    ``error``/``partial`` run, benchmark plan §10); ``raw_predictions`` and
    ``scored_predictions`` are both kept per case so the override is visible.
    """
    replicates = sorted({rep for case_runs in per_case_runs.values() for rep in case_runs})
    if expected_replicates is not None:
        replicates = sorted(set(replicates) | {int(rep) for rep in expected_replicates})
    n_expected = len(replicates)
    details: List[dict] = []
    agreement_counts: Counter = Counter()
    by_kind: Dict[str, List[str]] = {}

    for case_id in sorted(per_case_runs):
        case_runs = per_case_runs[case_id]
        ordered = {rep: case_runs[rep] for rep in sorted(case_runs)}
        predictions = [_scored_prediction(record) for record in ordered.values()]
        raw_predictions = {
            f"r{rep}": record.get("raw_prediction", record.get("prediction"))
            for rep, record in ordered.items()
        }
        scored_predictions = {
            f"r{rep}": _scored_prediction(record)
            for rep, record in ordered.items()
        }
        label, kind = _agreement(predictions)
        agreement_counts[label] += 1
        by_kind.setdefault(kind, []).append(case_id)
        missing = [rep for rep in replicates if rep not in ordered]
        details.append(
            {
                "case_id": case_id,
                "cve_id": next((record.get("cve_id") for record in ordered.values() if record.get("cve_id")), None),
                "replicates": {
                    f"r{rep}": {
                        "prediction": _scored_prediction(record),
                        "run_status": record.get("run_status"),
                    }
                    for rep, record in ordered.items()
                },
                "raw_predictions": raw_predictions,
                "scored_predictions": scored_predictions,
                "n_replicates": len(ordered),
                "missing_replicates": missing,
                "incomplete": bool(missing),
                "distinct_predictions": sorted({str(value) for value in predictions}),
                "agreement": label,
                "agreement_kind": kind,
            }
        )

    return {
        "n_cases": len(details),
        "replicates": replicates,
        "n_replicates_expected": n_expected,
        "agreement_counts": dict(sorted(agreement_counts.items())),
        "counts_by_kind": {kind: len(ids) for kind, ids in sorted(by_kind.items())},
        "unanimous_case_ids": by_kind.get("unanimous", []),
        "majority_case_ids": by_kind.get("majority", []),
        "all_different_case_ids": by_kind.get("all_different", []),
        "no_replicate_case_ids": by_kind.get("no_replicates", []),
        "incomplete_case_ids": [entry["case_id"] for entry in details if entry["incomplete"]],
        "cases": details,
        "voting": "none — replicates are reported separately; no vote and no replicate selection",
    }


# --------------------------------------------------------------------------- #
# report
# --------------------------------------------------------------------------- #
def _resolve_dir(value: str, manifest_path: Path) -> str:
    raw = Path(value)
    if raw.is_absolute():
        return str(raw)
    for base in (manifest_path.parent, Path.cwd()):
        candidate = base / raw
        if candidate.exists():
            return str(candidate)
    return str(manifest_path.parent / raw)


def validate_final(collected: dict, cases: List[dict],
                   eligibility: Optional[dict] = None) -> dict:
    """Pre-registered final-mode gate (benchmark plan §10 / D-067 / D-068).

    Requirements, all blocking:

    * exactly the three replicates ``[1, 2, 3]``; a missing replicate and an
      extra replicate (``4+``) are both errors;
    * one run directory per replicate (three independent replicates, not shards);
    * every replicate covers every **scored** case declared by the D-068
      eligibility manifest (``N = 65``): the 4 Roundcube ``config_on`` cases and
      the one ``Unresolved`` case (``CVE-2019-6341``) are outside the denominator
      and may be absent;
    * a scored case may not be present but unscorable (``missing_prediction``);
    * the manifest may not name a case absent from ``cases`` or one whose label is
      outside the metric denominator.

    A missing case is never auto-filled with ``Unknown``.  Returns a structured
    block; ``ok`` false means the caller must not emit the benchmark report.
    """
    by_id = {case["case_id"]: case for case in cases}
    errors: List[dict] = []

    if eligibility is not None:
        scored_ids = list(eligibility["scored_case_ids"])
        unknown_ids = [case_id for case_id in scored_ids if case_id not in by_id]
        denominator_ids = [case_id for case_id in scored_ids if case_id in by_id]
        label_mismatch = [
            case_id
            for case_id in denominator_ids
            if by_id[case_id].get("ground_truth_label") not in metrics.LABELS
        ]
        if unknown_ids:
            errors.append(
                {
                    "kind": "eligibility_unknown_case",
                    "case_ids": unknown_ids,
                    "n": len(unknown_ids),
                    "message": "eligibility manifest names case(s) absent from cases.json: "
                               + ", ".join(unknown_ids),
                }
            )
        if label_mismatch:
            errors.append(
                {
                    "kind": "eligibility_label_mismatch",
                    "case_ids": label_mismatch,
                    "n": len(label_mismatch),
                    "message": "manifest marks case(s) scored but their label is outside "
                               "the metric denominator: " + ", ".join(label_mismatch),
                }
            )
        scored_set = set(denominator_ids)
        excluded_ids = sorted(case_id for case_id in by_id if case_id not in scored_set)
        excluded_entries = [
            {
                "case_id": case_id,
                "reason": next(
                    (entry.get("reason") for entry in eligibility["excluded"]
                     if entry.get("case_id") == case_id),
                    "not in eligibility manifest",
                ),
            }
            for case_id in excluded_ids
        ]
        eligibility_block = {
            "path": eligibility["path"],
            "sha256": eligibility["sha256"],
            "n_scored": len(eligibility["scored_case_ids"]),
        }
    else:  # back-compat: label-derived denominator (no manifest supplied)
        denominator_ids = [
            case["case_id"] for case in cases
            if case.get("ground_truth_label") in metrics.LABELS
        ]
        excluded_ids = [
            case["case_id"] for case in cases
            if case.get("ground_truth_label") not in metrics.LABELS
        ]
        excluded_entries = [
            {"case_id": case_id, "reason": "label outside the metric denominator (Unresolved)"}
            for case_id in excluded_ids
        ]
        eligibility_block = None

    replicates = collected["replicates"]
    present = sorted(replicates)

    missing_replicates = [rep for rep in FINAL_REPLICATES if rep not in present]
    extra_replicates = [rep for rep in present if rep not in FINAL_REPLICATES]
    if missing_replicates:
        errors.append(
            {
                "kind": "missing_replicate",
                "replicates": missing_replicates,
                "message": "final mode requires exactly 3 replicates [1, 2, 3]; "
                           f"missing replicate(s) {missing_replicates}",
            }
        )
    if extra_replicates:
        errors.append(
            {
                "kind": "unexpected_replicate",
                "replicates": extra_replicates,
                "message": "final mode requires exactly 3 replicates [1, 2, 3]; "
                           f"unexpected replicate(s) {extra_replicates}",
            }
        )
    if collected["validation"]["invalid_id"]:
        errors.append(
            {
                "kind": "invalid_id",
                "n": len(collected["validation"]["invalid_id"]),
                "message": "unmappable assessment_id in the decision set",
            }
        )
    if collected["validation"]["duplicate_case_replicate"]:
        errors.append(
            {
                "kind": "duplicate_case_replicate",
                "n": len(collected["validation"]["duplicate_case_replicate"]),
                "message": "the same case appears twice in one replicate",
            }
        )
    if collected["validation"]["missing_prediction"]:
        errors.append(
            {
                "kind": "missing_prediction",
                "n": len(collected["validation"]["missing_prediction"]),
                "message": "a decision has an empty/unknown prediction (not auto-filled)",
            }
        )

    per_replicate: Dict[str, dict] = {}
    for replicate in FINAL_REPLICATES:
        if replicate not in replicates:
            per_replicate[f"r{replicate}"] = {
                "present": False,
                "run_dirs": collected["run_dirs"].get(replicate, []),
                "n_expected": len(denominator_ids),
                "n_present": 0,
                "missing_case_ids": list(denominator_ids),
                "unscorable_case_ids": [],
            }
            continue
        records = replicates[replicate]
        run_dirs = collected["run_dirs"].get(replicate, [])
        missing_cases = [case_id for case_id in denominator_ids if case_id not in records]
        unscorable_cases = [
            case_id
            for case_id in denominator_ids
            if case_id in records and not records[case_id].get("scorable")
        ]
        if len(run_dirs) != 1:
            errors.append(
                {
                    "kind": "multiple_run_dirs_for_replicate",
                    "replicate": replicate,
                    "run_dirs": run_dirs,
                    "message": f"replicate {replicate} must map to exactly one run directory "
                               f"(got {len(run_dirs)})",
                }
            )
        if missing_cases:
            errors.append(
                {
                    "kind": "missing_case",
                    "replicate": replicate,
                    "case_ids": missing_cases,
                    "n": len(missing_cases),
                    "message": f"replicate {replicate} is missing {len(missing_cases)} of "
                               f"{len(denominator_ids)} scored cases (not auto-filled as Unknown)",
                }
            )
        if unscorable_cases:
            errors.append(
                {
                    "kind": "unscorable_case",
                    "replicate": replicate,
                    "case_ids": unscorable_cases,
                    "n": len(unscorable_cases),
                    "message": f"replicate {replicate} has {len(unscorable_cases)} case(s) "
                               "with no valid prediction",
                }
            )
        per_replicate[f"r{replicate}"] = {
            "present": True,
            "run_dirs": run_dirs,
            "n_expected": len(denominator_ids),
            "n_present": len(denominator_ids) - len(missing_cases) - len(unscorable_cases),
            "n_missing": len(missing_cases),
            "n_unscorable": len(unscorable_cases),
            "missing_case_ids": missing_cases,
            "unscorable_case_ids": unscorable_cases,
            "n_completed": _status_counts(records.values()).get("completed", 0),
            "n_partial": _status_counts(records.values()).get("partial", 0),
            "n_error": _status_counts(records.values()).get("error", 0),
            "n_prediction_overridden": sum(
                1 for record in records.values() if record.get("prediction_overridden")
            ),
        }

    return {
        "enabled": True,
        "ok": not errors,
        "eligibility_manifest": eligibility_block,
        "expected_replicates": list(FINAL_REPLICATES),
        "present_replicates": present,
        "n_expected_scored_cases": len(denominator_ids),
        "excluded_from_denominator": excluded_entries,
        "per_replicate": per_replicate,
        "errors": errors,
    }


def _cohort_block(cases: List[dict], eligibility: Optional[dict] = None) -> dict:
    labels = {case["case_id"]: case.get("ground_truth_label") for case in cases}
    by_id = {case["case_id"]: case for case in cases}
    if eligibility is not None:
        scored_ids = [case_id for case_id in eligibility["scored_case_ids"] if case_id in by_id]
        scored_set = set(scored_ids)
        excluded = []
        for entry in eligibility["excluded"]:
            case_id = entry.get("case_id")
            case = by_id.get(case_id, {})
            excluded.append(
                {
                    "case_id": case_id,
                    "cve_id": entry.get("cve_id") or case.get("cve_id"),
                    "ground_truth_label": entry.get("ground_truth_label") or labels.get(case_id),
                    "reason": entry.get("reason"),
                }
            )
        excluded_ids = {entry["case_id"] for entry in excluded}
        for case_id in by_id:
            if case_id not in scored_set and case_id not in excluded_ids:
                excluded.append(
                    {
                        "case_id": case_id,
                        "cve_id": by_id[case_id].get("cve_id"),
                        "ground_truth_label": labels.get(case_id),
                        "reason": "not in eligibility manifest",
                    }
                )
        n_scored = len(scored_ids)
        eligibility_block = {
            "path": eligibility["path"],
            "sha256": eligibility["sha256"],
            "revision": (eligibility["payload"] or {}).get("revision"),
            "n_scored": (eligibility["payload"] or {}).get("n_scored"),
        }
    else:
        excluded = [
            {
                "case_id": case["case_id"],
                "cve_id": case["cve_id"],
                "ground_truth_label": case.get("ground_truth_label"),
                "reason": "label outside the metric denominator (Unresolved)",
            }
            for case in cases
            if case.get("ground_truth_label") not in metrics.LABELS
        ]
        n_scored = len(cases) - len(excluded)
        eligibility_block = None
    return {
        "n_cases": len(cases),
        "n_scored": n_scored,
        "n_unique_cves": len({case["cve_id"] for case in cases}),
        "n_labels": dict(sorted(Counter(labels.values()).items(), key=lambda item: str(item[0]))),
        "excluded_unresolved": [
            entry for entry in excluded
            if entry.get("ground_truth_label") not in metrics.LABELS
        ],
        "excluded_from_denominator": excluded,
        "eligibility_manifest": eligibility_block,
    }


def build_report(manifest: dict, manifest_path: Path, cases_path: Path,
                 final: bool = False,
                 eligibility_path: Path = ELIGIBILITY_MANIFEST) -> Tuple[dict, int]:
    """Full scoring report + exit code (0 = structurally valid).

    ``final=True`` loads the D-068 eligibility manifest and applies
    :func:`validate_final` before any metric is computed.  If the gate fails, a
    **diagnostic** report is returned (no ``per_replicate`` benchmark metrics)
    and the exit code is non-zero.  Final mode also restricts the scored case
    list to ``scored_case_ids`` (N=65) so the 5 excluded cases never enter the
    metric even if a run happened to include them.
    """
    cases, bridge = load_cases(cases_path)
    eligibility = load_eligibility(eligibility_path) if final else None
    entries = []
    for raw in manifest.get("runs") or []:
        entries.append({"replicate": int(raw["replicate"]), "dir": _resolve_dir(str(raw["dir"]), manifest_path)})

    collected = collect(entries, bridge)
    if final:
        # The 5 excluded cases are allowed to be absent; do not report them as
        # "missing measurements" in final mode, but keep the fact visible.
        scored_set = set(eligibility["scored_case_ids"])
        missing = collected["validation"]["missing_case"]
        collected["validation"] = dict(collected["validation"])
        collected["validation"]["missing_case"] = [
            item for item in missing if item["case_id"] in scored_set
        ]
        collected["validation"]["excluded_case_absent"] = [
            item for item in missing if item["case_id"] not in scored_set
        ]
    per_case = group_by_case(collected)
    cohort = _cohort_block(cases, eligibility)
    if final:
        scored_set = set(eligibility["scored_case_ids"])
        scored_cases = [case for case in cases if case["case_id"] in scored_set]
    else:
        scored_cases = cases

    final_block = validate_final(collected, cases, eligibility) if final else {"enabled": False}
    base_report = {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "method": METHOD,
        "evaluator_only": True,
        "note": (
            "labels joined after the decision was stored; metrics computed by "
            "experiments/methods/metrics.py::evaluate (D-026, not re-implemented)"
        ),
        "metric_source": {
            "module": "experiments/methods/metrics.py",
            "sha256": _sha256_file(Path(metrics.__file__)),
            "entrypoint": "evaluate(per_method_predictions, cases)",
        },
        "manifest": {"path": str(manifest_path), "n_runs": len(entries)},
        "cases": {"path": str(cases_path), "sha256": _sha256_file(cases_path)},
        "cohort": cohort,
        "validation": collected["validation"],
        "final_mode": final_block,
    }

    if final and not final_block["ok"]:
        blocked_report = dict(base_report)
        blocked_report.update(
            {
                "blocked": True,
                "blocked_reasons": [error["message"] for error in final_block["errors"]],
                "note": (
                    "final mode blocked: no benchmark metrics were computed and no missing "
                    "case was filled with Unknown (benchmark plan §10 / D-067)"
                ),
            }
        )
        return blocked_report, 1

    per_replicate: Dict[str, dict] = {}
    for replicate in sorted(collected["replicates"]):
        records = collected["replicates"][replicate]
        predictions = {
            case_id: record["scored_prediction"]
            for case_id, record in records.items()
            if record.get("scorable")
        }
        scored = score(predictions, scored_cases)
        statuses = _status_counts(records.values())
        final_rep = (final_block.get("per_replicate") or {}).get(f"r{replicate}") or {}
        per_replicate[f"r{replicate}"] = {
            "run_dirs": collected["run_dirs"].get(replicate, []),
            "n_expected": scored["n_expected"],
            "n_present": scored["n_present"],
            "n_missing": len(scored["missing_case_ids"]),
            "n_expected_scored": final_rep.get("n_expected"),
            "n_present_scored": final_rep.get("n_present"),
            "complete_scored": (
                final_rep.get("n_present") == final_rep.get("n_expected")
                if final_rep else None
            ),
            "n_completed": statuses.get("completed", 0),
            "n_partial": statuses.get("partial", 0),
            "n_error": statuses.get("error", 0),
            "n_scored": scored["scores"]["N"],
            "n_prediction_overridden": sum(
                1 for record in records.values() if record.get("prediction_overridden")
            ),
            "completeness": scored["completeness"],
            "missing_case_ids": scored["missing_case_ids"],
            "confusion": scored["confusion"],
            "scores": scored["scores"],
            "excluded_unresolved": scored["excluded_unresolved"],
            "invalid_id": [entry for entry in collected["validation"]["invalid_id"] if entry["replicate"] == replicate],
        }

    report = dict(base_report)
    report.update(
        {
            "per_replicate": per_replicate,
            "attribution": attribution(per_case),
            "consistency": consistency(per_case, expected_replicates=collected["replicates"].keys()),
        }
    )
    rc = 0 if collected["validation"]["ok"] else 1
    return report, rc


def _print_summary(report: dict, path: Optional[Path]) -> None:
    cohort = report["cohort"]
    validation = report["validation"]
    print(f"cohort: {cohort['n_cases']} cases / {cohort['n_unique_cves']} CVE ids / "
          f"n_scored={cohort['n_scored']} (excluded Unresolved={len(cohort['excluded_unresolved'])}, "
          f"excluded total={len(cohort.get('excluded_from_denominator') or [])})")
    eligibility = cohort.get("eligibility_manifest")
    if eligibility:
        print("eligibility: {} (revision {}, n_scored={}, sha256={}…)".format(
            eligibility.get("path"),
            eligibility.get("revision"),
            eligibility.get("n_scored"),
            (eligibility.get("sha256") or "")[:8],
        ))
    print("validation: invalid_id={} duplicate={} missing_prediction={} missing_case={} ok={}".format(
        len(validation["invalid_id"]),
        len(validation["duplicate_case_replicate"]),
        len(validation["missing_prediction"]),
        len(validation["missing_case"]),
        validation["ok"],
    ))
    final_block = report.get("final_mode") or {}
    if final_block.get("enabled"):
        print("final mode: expected_replicates={} present={} expected_scored_cases={} ok={}".format(
            final_block.get("expected_replicates"),
            final_block.get("present_replicates"),
            final_block.get("n_expected_scored_cases"),
            final_block.get("ok"),
        ))
    if report.get("blocked"):
        for reason in report.get("blocked_reasons") or []:
            print(f"BLOCKED: {reason}", file=sys.stderr)
        print("final mode blocked: no benchmark metrics emitted", file=sys.stderr)
        if path is not None:
            print(f"wrote diagnostic report {path}", file=sys.stderr)
        return
    for name, block in report["per_replicate"].items():
        scores = block["scores"]
        print(
            f"{name}: N={scores['N']} TP={block['confusion']['TP']} FP={block['confusion']['FP']} "
            f"TN={block['confusion']['TN']} FN_def={block['confusion']['FN_def']} "
            f"U_A={block['confusion']['U_A']} U_N={block['confusion']['U_N']} "
            f"precision={scores['precision']} recall={scores['recall']} F1={scores['F1']} "
            f"coverage={scores['coverage']} unknown={scores['unknown_rate']} "
            f"| present={block['n_present']}/{block['n_expected']} complete={block['completeness']} "
            f"| run_status completed={block['n_completed']} partial={block['n_partial']} error={block['n_error']}"
            f" | raw_scored_overrides={block['n_prediction_overridden']}"
            + (
                f" | scored_cases={block['n_present_scored']}/{block['n_expected_scored']}"
                if block.get("n_expected_scored") is not None else ""
            )
        )
    consistency_block = report["consistency"]
    print(f"consistency ({consistency_block['n_replicates_expected']} replicates): "
          f"{consistency_block['agreement_counts']} — no vote, replicates kept separate")
    if path is not None:
        print(f"wrote {path}")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Score stored Fusion v2 decisions through the frozen metrics.py (evaluator side)."
    )
    parser.add_argument("--manifest", required=True, help='JSON {"runs": [{"replicate": 1, "dir": "..."}]}')
    parser.add_argument("--cases", default=str(DEFAULT_CASES), help="case metadata (default: methods/data/cases.json)")
    parser.add_argument(
        "--eligibility",
        default=str(ELIGIBILITY_MANIFEST),
        help="D-068 scored-cohort manifest used by --final (default: config/benchmark-eligibility.json)",
    )
    parser.add_argument("--out", default=None, help="write the full JSON report here")
    parser.add_argument(
        "--final",
        action="store_true",
        help="pre-registered final gate: exactly replicates [1,2,3] x all N=65 scored cases "
             "from config/benchmark-eligibility.json, else block",
    )
    args = parser.parse_args(argv)

    manifest_path = Path(args.manifest)
    if not manifest_path.exists():
        print(f"error: manifest not found: {manifest_path}", file=sys.stderr)
        return 2
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"error: manifest is not valid JSON: {exc}", file=sys.stderr)
        return 2
    if not isinstance(manifest, dict) or not isinstance(manifest.get("runs"), list):
        print("error: manifest must be an object with a 'runs' list", file=sys.stderr)
        return 2

    try:
        report, rc = build_report(
            manifest,
            manifest_path,
            Path(args.cases),
            final=args.final,
            eligibility_path=Path(args.eligibility),
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    out_path = None
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    _print_summary(report, out_path)
    return rc


if __name__ == "__main__":  # pragma: no cover - CLI entry
    raise SystemExit(main())
